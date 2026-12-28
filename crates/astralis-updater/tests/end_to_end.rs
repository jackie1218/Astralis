//! End-to-end integration tests spinning up a real local Tokio + Hyper mock GitHub Releases server.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::io::{self, Cursor, Write};
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tempfile::tempdir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zip::write::SimpleFileOptions;

use astralis_updater::{
    AutoUpdater, GitHubRelease, PlatformTarget, ReleaseAsset, SHA256SUMS_ASSET_NAME,
    UpdateCheckResult, UpdateConfig, UpdaterError, apply_update, compute_sha256_bytes,
    extract_archive,
};

#[derive(Clone)]
enum MockRoute {
    Json(String),
    Bytes(Vec<u8>),
    Redirect { status: StatusCode, location: String },
    Status(StatusCode),
}

struct MockServer {
    base_url: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl MockServer {
    fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

fn build_tar_gz(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut encoder);
        for &(path, contents, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            builder.append_data(&mut header, path, contents).unwrap();
        }
        builder.finish().unwrap();
    }
    encoder.finish().unwrap()
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        for &(path, contents) in entries {
            let opts = SimpleFileOptions::default().unix_permissions(0o755);
            zip.start_file(path, opts).unwrap();
            zip.write_all(contents).unwrap();
        }
        zip.finish().unwrap();
    }
    cursor.into_inner()
}

fn test_config(base_url: &str, current: &str, allow_prerelease: bool) -> UpdateConfig {
    let mut cfg = UpdateConfig::for_astralis(semver::Version::parse(current).unwrap());
    cfg.api_base_url = base_url.to_string();
    cfg.allow_prerelease = allow_prerelease;
    cfg
}

#[tokio::test]
async fn e2e_tar_gz_update_check_download_verify_and_apply() {
    let tag = "v0.2.0";
    let asset_name = PlatformTarget::LinuxX86_64.expected_asset_name(tag);
    let archive_bytes = build_tar_gz(&[
        (
            "astralis-v0.2.0-linux-x86_64/astralis",
            b"#!/bin/sh\necho astralis-0.2.0\n",
            0o644, // Intentionally non-exec in archive to verify apply_update sets 0o755
        ),
        (
            "astralis-v0.2.0-linux-x86_64/libastralis_helper.so.1",
            b"ELF-NEW-SHARED-LIB",
            0o644,
        ),
    ]);
    let sha256 = compute_sha256_bytes(&archive_bytes);
    let checksums_txt = format!("{sha256}  {asset_name}\n");

    let mut routes = HashMap::new();
    // Simulate GitHub Releases CDN redirect chain (302 -> 307 -> 200)
    routes.insert(
        format!("/download/{asset_name}"),
        MockRoute::Redirect {
            status: StatusCode::FOUND,
            location: format!("/cdn-hop/{asset_name}"),
        },
    );
    routes.insert(
        format!("/cdn-hop/{asset_name}"),
        MockRoute::Redirect {
            status: StatusCode::TEMPORARY_REDIRECT,
            location: format!("/objects/{asset_name}"),
        },
    );
    routes.insert(
        format!("/objects/{asset_name}"),
        MockRoute::Bytes(archive_bytes),
    );
    routes.insert(
        "/download/SHA256SUMS.txt".to_string(),
        MockRoute::Bytes(checksums_txt.into_bytes()),
    );

    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: Some("Astralis 0.2.0".to_string()),
            body: Some("Security fixes and performance improvements".to_string()),
            draft: false,
            prerelease: false,
            html_url: format!("{base}/releases/tag/{tag}"),
            published_at: Some("2026-12-28T01:00:00Z".to_string()),
            assets: vec![
                ReleaseAsset {
                    name: asset_name.clone(),
                    browser_download_url: format!("{base}/download/{asset_name}"),
                    size: 0,
                    content_type: Some("application/gzip".to_string()),
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/SHA256SUMS.txt"),
                    size: 0,
                    content_type: Some("text/plain".to_string()),
                },
            ],
        };
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );
        routes
    })
    .await;

    let updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.1.0", false),
        PlatformTarget::LinuxX86_64,
    )
    .unwrap();

    let check = updater.check_for_update().await.unwrap();
    let info = match check {
        UpdateCheckResult::UpdateAvailable(info) => info,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    assert_eq!(info.version, semver::Version::new(0, 2, 0));
    assert_eq!(info.asset.name, asset_name);

    let staging = tempdir().unwrap();
    let verified = updater
        .download_and_verify(&info, staging.path())
        .await
        .unwrap();
    assert_eq!(verified.sha256, sha256);
    assert!(verified.archive_path.exists());
    assert!(verified.checksums_path.exists());

    // Prepare mock existing installation.
    let install_dir = tempdir().unwrap();
    let target_exe = install_dir.path().join("astralis");
    let existing_so = install_dir.path().join("libastralis_helper.so.1");
    fs::write(&target_exe, b"#!/bin/sh\necho astralis-0.1.0\n").unwrap();
    fs::write(&existing_so, b"ELF-OLD-SHARED-LIB").unwrap();

    let applied = apply_update(&verified, &target_exe).unwrap();
    assert_eq!(applied.version, semver::Version::new(0, 2, 0));
    assert_eq!(applied.target_exe, target_exe);
    assert_eq!(applied.updated_runtime_libs, vec![existing_so.clone()]);

    assert_eq!(
        fs::read(&target_exe).unwrap(),
        b"#!/bin/sh\necho astralis-0.2.0\n"
    );
    assert_eq!(fs::read(&existing_so).unwrap(), b"ELF-NEW-SHARED-LIB");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&target_exe).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }
}

#[tokio::test]
async fn e2e_zip_update_check_download_verify_and_apply() {
    let tag = "v0.2.0";
    let asset_name = PlatformTarget::WindowsX86_64.expected_asset_name(tag);
    let archive_bytes = build_zip(&[
        ("astralis-v0.2.0-windows-x86_64/astralis.exe", b"MZ-ASTRALIS-0.2.0"),
        ("astralis-v0.2.0-windows-x86_64/libEGL.dll", b"MZ-NEW-EGL"),
        ("astralis-v0.2.0-windows-x86_64/libGLESv2.dll", b"MZ-NEW-GLESV2"),
    ]);
    let sha256 = compute_sha256_bytes(&archive_bytes);
    // Test binary-mode ` *` format in SHA256SUMS.txt
    let checksums_txt = format!("{sha256} *{asset_name}\r\n");

    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: Some("Astralis 0.2.0".to_string()),
            body: None,
            draft: false,
            prerelease: false,
            html_url: format!("{base}/releases/tag/{tag}"),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: asset_name.clone(),
                    browser_download_url: format!("{base}/download/{asset_name}"),
                    size: archive_bytes.len() as u64,
                    content_type: Some("application/zip".to_string()),
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/SHA256SUMS.txt"),
                    size: checksums_txt.len() as u64,
                    content_type: Some("text/plain".to_string()),
                },
            ],
        };

        let mut routes = HashMap::new();
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );
        routes.insert(
            format!("/download/{asset_name}"),
            MockRoute::Bytes(archive_bytes),
        );
        routes.insert(
            "/download/SHA256SUMS.txt".to_string(),
            MockRoute::Bytes(checksums_txt.into_bytes()),
        );
        routes
    })
    .await;

    let updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.1.0", false),
        PlatformTarget::WindowsX86_64,
    )
    .unwrap();

    let UpdateCheckResult::UpdateAvailable(info) = updater.check_for_update().await.unwrap() else {
        panic!("expected UpdateAvailable for Windows zip release");
    };

    let staging = tempdir().unwrap();
    let verified = updater
        .download_and_verify(&info, staging.path())
        .await
        .unwrap();

    let install_dir = tempdir().unwrap();
    let target_exe = install_dir.path().join("astralis.exe");
    fs::write(&target_exe, b"MZ-ASTRALIS-0.1.0").unwrap();
    fs::write(install_dir.path().join("libEGL.dll"), b"MZ-OLD-EGL").unwrap();

    let applied = apply_update(&verified, &target_exe).unwrap();
    assert_eq!(applied.version, semver::Version::new(0, 2, 0));
    assert_eq!(applied.updated_runtime_libs.len(), 2);
    assert_eq!(fs::read(&target_exe).unwrap(), b"MZ-ASTRALIS-0.2.0");
    assert_eq!(
        fs::read(install_dir.path().join("libEGL.dll")).unwrap(),
        b"MZ-NEW-EGL"
    );
    assert_eq!(
        fs::read(install_dir.path().join("libGLESv2.dll")).unwrap(),
        b"MZ-NEW-GLESV2"
    );
}

#[tokio::test]
async fn e2e_rejects_tampered_archive_and_leaves_no_unverified_file() {
    let tag = "v0.2.0";
    let asset_name = PlatformTarget::LinuxX86_64.expected_asset_name(tag);
    let good_bytes = build_tar_gz(&[("astralis", b"authentic-binary", 0o755)]);
    let expected_sha256 = compute_sha256_bytes(&good_bytes);
    let mut tampered_bytes = good_bytes.clone();
    let last = tampered_bytes.len() - 1;
    tampered_bytes[last] ^= 0xFF;

    let checksums_txt = format!("{expected_sha256}  {asset_name}\n");

    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: None,
            body: None,
            draft: false,
            prerelease: false,
            html_url: String::new(),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: asset_name.clone(),
                    browser_download_url: format!("{base}/download/{asset_name}"),
                    size: tampered_bytes.len() as u64,
                    content_type: None,
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/SHA256SUMS.txt"),
                    size: checksums_txt.len() as u64,
                    content_type: None,
                },
            ],
        };
        let mut routes = HashMap::new();
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );
        routes.insert(
            format!("/download/{asset_name}"),
            MockRoute::Bytes(tampered_bytes),
        );
        routes.insert(
            "/download/SHA256SUMS.txt".to_string(),
            MockRoute::Bytes(checksums_txt.into_bytes()),
        );
        routes
    })
    .await;

    let updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.1.0", false),
        PlatformTarget::LinuxX86_64,
    )
    .unwrap();

    let UpdateCheckResult::UpdateAvailable(info) = updater.check_for_update().await.unwrap() else {
        panic!("expected UpdateAvailable");
    };

    let staging = tempdir().unwrap();
    let err = updater
        .download_and_verify(&info, staging.path())
        .await
        .unwrap_err();
    assert!(matches!(err, UpdaterError::ChecksumMismatch { .. }));

    // Ensure neither the final archive nor the .part temp file remains on disk.
    assert!(!staging.path().join(&asset_name).exists());
    assert!(!staging.path().join(format!("{asset_name}.part")).exists());
}

#[tokio::test]
async fn e2e_rejects_missing_sha256sums_and_missing_entry() {
    let tag = "v0.2.0";
    let asset_name = PlatformTarget::LinuxX86_64.expected_asset_name(tag);
    let archive_bytes = build_tar_gz(&[("astralis", b"bin", 0o755)]);

    // Case 1: SHA256SUMS.txt returns 404 during download_and_verify.
    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: None,
            body: None,
            draft: false,
            prerelease: false,
            html_url: String::new(),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: asset_name.clone(),
                    browser_download_url: format!("{base}/download/{asset_name}"),
                    size: archive_bytes.len() as u64,
                    content_type: None,
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/missing-sums"),
                    size: 0,
                    content_type: None,
                },
            ],
        };
        let mut routes = HashMap::new();
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );
        routes.insert(
            format!("/download/{asset_name}"),
            MockRoute::Bytes(archive_bytes.clone()),
        );
        routes.insert(
            "/download/missing-sums".to_string(),
            MockRoute::Status(StatusCode::NOT_FOUND),
        );
        routes.insert(
            "/download/incomplete-sums".to_string(),
            MockRoute::Bytes(
                format!("{}  other-platform.tar.gz\n", "a".repeat(64)).into_bytes(),
            ),
        );
        routes
    })
    .await;

    let updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.1.0", false),
        PlatformTarget::LinuxX86_64,
    )
    .unwrap();

    let UpdateCheckResult::UpdateAvailable(mut info) = updater.check_for_update().await.unwrap()
    else {
        panic!("expected UpdateAvailable");
    };

    let staging = tempdir().unwrap();
    let err = updater
        .download_and_verify(&info, staging.path())
        .await
        .unwrap_err();
    assert!(matches!(err, UpdaterError::MissingChecksumsAsset { .. }));

    // Case 2: SHA256SUMS.txt exists, but omits an entry for the target archive.
    info.checksums_asset.browser_download_url =
        format!("{}/download/incomplete-sums", server.base_url());
    let err = updater
        .download_and_verify(&info, staging.path())
        .await
        .unwrap_err();
    assert!(matches!(err, UpdaterError::ChecksumEntryMissing { .. }));
}

#[tokio::test]
async fn e2e_prerelease_channel_and_up_to_date() {
    let server = start_server_with_builder(|base| {
        let mk_release = |tag: &str, prerelease: bool, draft: bool| GitHubRelease {
            tag_name: tag.to_string(),
            name: None,
            body: None,
            draft,
            prerelease,
            html_url: String::new(),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: PlatformTarget::MacosAarch64.expected_asset_name(tag),
                    browser_download_url: format!("{base}/download/{tag}"),
                    size: 100,
                    content_type: None,
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/sums-{tag}"),
                    size: 64,
                    content_type: None,
                },
            ],
        };

        let releases = vec![
            mk_release("v0.4.0", false, true), // draft -> skipped
            mk_release("v0.3.0-beta.1", true, false),
            mk_release("v0.3.0-beta.2", true, false),
            mk_release("v0.2.0", false, false),
        ];

        let mut routes = HashMap::new();
        routes.insert(
            "/repos/jackie1218/Astralis/releases".to_string(),
            MockRoute::Json(serde_json::to_string(&releases).unwrap()),
        );
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&releases[3]).unwrap()),
        );
        routes
    })
    .await;

    // Stable channel on 0.2.0 -> up to date
    let stable_updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.2.0", false),
        PlatformTarget::MacosAarch64,
    )
    .unwrap();
    let res = stable_updater.check_for_update().await.unwrap();
    assert!(matches!(res, UpdateCheckResult::UpToDate { .. }));

    // Prerelease channel on 0.2.0 -> picks v0.3.0-beta.2 (skipping draft v0.4.0)
    let beta_updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.2.0", true),
        PlatformTarget::MacosAarch64,
    )
    .unwrap();
    let res = beta_updater.check_for_update().await.unwrap();
    match res {
        UpdateCheckResult::UpdateAvailable(info) => {
            assert_eq!(info.version, semver::Version::parse("0.3.0-beta.2").unwrap());
            assert!(info.prerelease);
            assert_eq!(info.asset.name, "astralis-v0.3.0-beta.2-macos-aarch64.tar.gz");
        }
        other => panic!("expected prerelease UpdateAvailable, got {other:?}"),
    }
}

#[tokio::test]
async fn e2e_redirect_limit_allows_5_hops_and_rejects_6() {
    let tag = "v0.2.0";
    let asset_name = PlatformTarget::LinuxX86_64.expected_asset_name(tag);

    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: None,
            body: None,
            draft: false,
            prerelease: false,
            html_url: String::new(),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: asset_name.clone(),
                    browser_download_url: format!("{base}/asset"),
                    size: 10,
                    content_type: None,
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/sums"),
                    size: 10,
                    content_type: None,
                },
            ],
        };

        let mut routes = HashMap::new();
        // Chain of exactly 5 redirects for /ok/repos/jackie1218/Astralis/releases/latest
        routes.insert(
            "/ok/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Redirect {
                status: StatusCode::MOVED_PERMANENTLY,
                location: "/hop/1".to_string(),
            },
        );
        routes.insert(
            "/hop/1".to_string(),
            MockRoute::Redirect {
                status: StatusCode::FOUND,
                location: "/hop/2".to_string(),
            },
        );
        routes.insert(
            "/hop/2".to_string(),
            MockRoute::Redirect {
                status: StatusCode::TEMPORARY_REDIRECT,
                location: "/hop/3".to_string(),
            },
        );
        routes.insert(
            "/hop/3".to_string(),
            MockRoute::Redirect {
                status: StatusCode::PERMANENT_REDIRECT,
                location: "/hop/4".to_string(),
            },
        );
        routes.insert(
            "/hop/4".to_string(),
            MockRoute::Redirect {
                status: StatusCode::FOUND,
                location: "/hop/5".to_string(),
            },
        );
        routes.insert(
            "/hop/5".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );

        // Chain of 6 redirects for /too-many/repos/jackie1218/Astralis/releases/latest
        routes.insert(
            "/too-many/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Redirect {
                status: StatusCode::FOUND,
                location: "/ok/repos/jackie1218/Astralis/releases/latest".to_string(),
            },
        );
        routes
    })
    .await;

    // 5 hops succeed
    let ok_updater = AutoUpdater::with_target(
        test_config(&format!("{}/ok", server.base_url()), "0.1.0", false),
        PlatformTarget::LinuxX86_64,
    )
    .unwrap();
    assert!(matches!(
        ok_updater.check_for_update().await.unwrap(),
        UpdateCheckResult::UpdateAvailable(_)
    ));

    // 6 hops fail with TooManyRedirects { limit: 5 }
    let bad_updater = AutoUpdater::with_target(
        test_config(&format!("{}/too-many", server.base_url()), "0.1.0", false),
        PlatformTarget::LinuxX86_64,
    )
    .unwrap();
    let err = bad_updater.check_for_update().await.unwrap_err();
    assert!(matches!(err, UpdaterError::TooManyRedirects { limit: 5, .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_blocking_wrappers_work_from_sync_and_async_contexts() {
    let tag = "v0.2.0";
    let asset_name = PlatformTarget::LinuxX86_64.expected_asset_name(tag);
    let archive_bytes = build_tar_gz(&[("astralis", b"blocking-bin", 0o755)]);
    let sha256 = compute_sha256_bytes(&archive_bytes);
    let checksums = format!("{sha256}  {asset_name}\n");

    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: None,
            body: None,
            draft: false,
            prerelease: false,
            html_url: String::new(),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: asset_name.clone(),
                    browser_download_url: format!("{base}/download/{asset_name}"),
                    size: archive_bytes.len() as u64,
                    content_type: None,
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/SHA256SUMS.txt"),
                    size: checksums.len() as u64,
                    content_type: None,
                },
            ],
        };
        let mut routes = HashMap::new();
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );
        routes.insert(
            format!("/download/{asset_name}"),
            MockRoute::Bytes(archive_bytes),
        );
        routes.insert(
            "/download/SHA256SUMS.txt".to_string(),
            MockRoute::Bytes(checksums.into_bytes()),
        );
        routes
    })
    .await;

    let updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.1.0", false),
        PlatformTarget::LinuxX86_64,
    )
    .unwrap();

    // 1. Call blocking API from a plain synchronous OS thread (no Tokio runtime on thread).
    let updater_for_thread = updater.clone();
    let info = std::thread::spawn(move || {
        let res = updater_for_thread.check_for_update_blocking().unwrap();
        match res {
            UpdateCheckResult::UpdateAvailable(info) => info,
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }
    })
    .join()
    .unwrap();

    // 2. Call blocking API repeatedly from inside an active Tokio runtime without panicking.
    let second = updater.check_for_update_blocking().unwrap();
    assert!(matches!(second, UpdateCheckResult::UpdateAvailable(_)));

    let staging = tempdir().unwrap();
    let verified = updater
        .download_and_verify_blocking(&info, staging.path())
        .unwrap();
    assert_eq!(verified.sha256, sha256);
}

#[test]
fn rejects_two_step_symlink_directory_overwrite_in_tar() {
    let tmp = tempdir().unwrap();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut encoder);
        // Step 1: safe-looking symlink inside dest_dir pointing to a directory
        let mut dir_hdr = tar::Header::new_gnu();
        dir_hdr.set_entry_type(tar::EntryType::Directory);
        dir_hdr.set_size(0);
        dir_hdr.set_mode(0o755);
        builder.append_data(&mut dir_hdr, "realdir", io::empty()).unwrap();

        let mut sym_hdr = tar::Header::new_gnu();
        sym_hdr.set_entry_type(tar::EntryType::Symlink);
        sym_hdr.set_size(0);
        sym_hdr.set_mode(0o777);
        builder
            .append_link(&mut sym_hdr, "linkdir", "realdir")
            .unwrap();

        // Step 2: attempt to write through the symlinked directory
        let payload = b"through-symlink";
        let mut file_hdr = tar::Header::new_gnu();
        file_hdr.set_entry_type(tar::EntryType::Regular);
        file_hdr.set_size(payload.len() as u64);
        file_hdr.set_mode(0o644);
        builder
            .append_data(&mut file_hdr, "linkdir/payload.txt", &payload[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let tar_bytes = encoder.finish().unwrap();
    let tar_path = tmp.path().join("two_step.tar.gz");
    fs::write(&tar_path, tar_bytes).unwrap();

    let out_dir = tmp.path().join("out");
    let err = extract_archive(&tar_path, &out_dir, PlatformTarget::LinuxX86_64).unwrap_err();
    assert!(matches!(err, UpdaterError::PathTraversal { .. }));
}

async fn start_server_with_builder<F>(build_routes: F) -> MockServer
where
    F: FnOnce(&str) -> HashMap<String, MockRoute>,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let routes = Arc::new(build_routes(&base_url));
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else { break; };
                    let routes = Arc::clone(&routes);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let routes = Arc::clone(&routes);
                            async move {
                                if req.headers().get(header::USER_AGENT).is_none() {
                                    let resp = Response::builder()
                                        .status(StatusCode::FORBIDDEN)
                                        .body(Full::new(Bytes::from_static(b"missing user-agent")))
                                        .unwrap();
                                    return Ok::<_, Infallible>(resp);
                                }

                                let path = req.uri().path().to_string();
                                let resp = match routes.get(&path) {
                                    Some(MockRoute::Json(body)) => Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(body.clone())))
                                        .unwrap(),
                                    Some(MockRoute::Bytes(data)) => Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "application/octet-stream")
                                        .body(Full::new(Bytes::from(data.clone())))
                                        .unwrap(),
                                    Some(MockRoute::Redirect { status, location }) => {
                                        Response::builder()
                                            .status(*status)
                                            .header(header::LOCATION, location.as_str())
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    }
                                    Some(MockRoute::Status(code)) => Response::builder()
                                        .status(*code)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    None => Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(b"not found")))
                                        .unwrap(),
                                };
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    MockServer {
        base_url,
        shutdown_tx: Some(shutdown_tx),
    }
}

#[tokio::test]
async fn e2e_appimage_update_selects_appimage_and_swaps_in_place() {
    let tag = "v0.2.0";
    let tar_name = PlatformTarget::LinuxX86_64.expected_asset_name(tag);
    let appimage_name = PlatformTarget::LinuxX86_64AppImage.expected_asset_name(tag);

    let tar_bytes = build_tar_gz(&[("astralis", b"tar-binary-v0.2.0", 0o755)]);
    let appimage_bytes = b"\x7fELF-astralis-v0.2.0-appimage".to_vec();

    let tar_sha = compute_sha256_bytes(&tar_bytes);
    let appimage_sha = compute_sha256_bytes(&appimage_bytes);
    let checksums_txt = format!("{tar_sha}  {tar_name}\n{appimage_sha}  {appimage_name}\n");

    let server = start_server_with_builder(|base| {
        let release = GitHubRelease {
            tag_name: tag.to_string(),
            name: Some("Astralis v0.2.0".to_string()),
            body: Some("Includes Linux AppImage.".to_string()),
            draft: false,
            prerelease: false,
            html_url: format!("{base}/releases/tag/{tag}"),
            published_at: None,
            assets: vec![
                ReleaseAsset {
                    name: tar_name.clone(),
                    browser_download_url: format!("{base}/download/{tar_name}"),
                    size: tar_bytes.len() as u64,
                    content_type: Some("application/gzip".to_string()),
                },
                ReleaseAsset {
                    name: appimage_name.clone(),
                    browser_download_url: format!("{base}/download/{appimage_name}"),
                    size: appimage_bytes.len() as u64,
                    content_type: Some("application/octet-stream".to_string()),
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: format!("{base}/download/SHA256SUMS.txt"),
                    size: checksums_txt.len() as u64,
                    content_type: Some("text/plain".to_string()),
                },
            ],
        };

        let mut routes = HashMap::new();
        routes.insert(
            "/repos/jackie1218/Astralis/releases/latest".to_string(),
            MockRoute::Json(serde_json::to_string(&release).unwrap()),
        );
        routes.insert(
            format!("/download/{tar_name}"),
            MockRoute::Bytes(tar_bytes.clone()),
        );
        routes.insert(
            format!("/download/{appimage_name}"),
            MockRoute::Bytes(appimage_bytes.clone()),
        );
        routes.insert(
            "/download/SHA256SUMS.txt".to_string(),
            MockRoute::Bytes(checksums_txt.as_bytes().to_vec()),
        );
        routes
    })
    .await;

    let updater = AutoUpdater::with_target(
        test_config(server.base_url(), "0.1.2", false),
        PlatformTarget::LinuxX86_64AppImage,
    )
    .unwrap();

    let UpdateCheckResult::UpdateAvailable(info) = updater.check_for_update().await.unwrap() else {
        panic!("expected UpdateAvailable");
    };
    assert_eq!(info.asset.name, appimage_name);
    assert_eq!(info.target, PlatformTarget::LinuxX86_64AppImage);

    let staging = tempdir().unwrap();
    let verified = updater
        .download_and_verify(&info, staging.path())
        .await
        .unwrap();
    assert_eq!(verified.sha256, appimage_sha);

    let install_dir = tempdir().unwrap();
    let installed_appimage = install_dir.path().join("Astralis.AppImage");
    fs::write(&installed_appimage, b"old-appimage-v0.1.2").unwrap();

    let applied = apply_update(&verified, &installed_appimage).unwrap();
    assert_eq!(applied.version, semver::Version::new(0, 2, 0));
    assert_eq!(fs::read(&installed_appimage).unwrap(), appimage_bytes);
}
