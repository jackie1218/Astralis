//! GitHub Releases API discovery, SemVer tag comparison, and HTTPS transport.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::{Result, UpdaterError};
use crate::platform::PlatformTarget;
use crate::verify::SHA256SUMS_ASSET_NAME;

/// Default GitHub repository owner for Astralis releases.
pub const DEFAULT_REPO_OWNER: &str = "jackie1218";
/// Default GitHub repository name for Astralis releases.
pub const DEFAULT_REPO_NAME: &str = "Astralis";
/// Default GitHub REST API base URL.
pub const DEFAULT_API_BASE_URL: &str = "https://api.github.com";

/// Maximum number of HTTP redirects (`301`/`302`/`307`/`308`) followed per request.
pub const MAX_REDIRECTS: usize = 5;

/// Safety cap for JSON / `SHA256SUMS.txt` metadata responses (16 MiB).
const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
/// Safety cap for streamed release archive downloads (1 GiB).
const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
/// Timeout for metadata API and checksum requests.
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout for streaming a release archive download.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

pub(crate) type HttpsClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// Configuration for [`AutoUpdater`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateConfig {
    /// GitHub repository owner (e.g. `"jackie1218"`).
    pub repo_owner: String,
    /// GitHub repository name (e.g. `"Astralis"`).
    pub repo_name: String,
    /// Currently installed version of the application.
    pub current_version: semver::Version,
    /// Base URL for the GitHub REST API (defaults to `"https://api.github.com"`).
    pub api_base_url: String,
    /// Whether prerelease versions (e.g. `v0.2.0-beta.1`) are eligible as updates.
    pub allow_prerelease: bool,
    /// HTTP `User-Agent` header value sent to GitHub API and asset servers.
    pub user_agent: String,
}

impl UpdateConfig {
    /// Creates the default update configuration targeting `jackie1218/Astralis` on GitHub.
    pub fn for_astralis(current_version: semver::Version) -> Self {
        let user_agent = format!("Astralis-Updater/{current_version}");
        Self {
            repo_owner: DEFAULT_REPO_OWNER.to_string(),
            repo_name: DEFAULT_REPO_NAME.to_string(),
            current_version,
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            allow_prerelease: false,
            user_agent,
        }
    }
}

/// A single downloadable file attached to a GitHub release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    /// Filename of the asset (e.g. `"astralis-v0.2.0-linux-x86_64.tar.gz"`).
    pub name: String,
    /// Direct download URL (typically redirects to GitHub's object storage CDN).
    pub browser_download_url: String,
    /// Size of the asset in bytes, if reported by GitHub.
    #[serde(default)]
    pub size: u64,
    /// MIME content type, if reported by GitHub.
    #[serde(default)]
    pub content_type: Option<String>,
}

/// Subset of a GitHub Releases API response payload used by the updater.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRelease {
    /// Git tag associated with the release (e.g. `"v0.2.0"` or `"v0.2.0-beta.1"`).
    pub tag_name: String,
    /// Human-readable release title.
    #[serde(default)]
    pub name: Option<String>,
    /// Markdown release notes body.
    #[serde(default)]
    pub body: Option<String>,
    /// Whether this release is an unpublished draft.
    #[serde(default)]
    pub draft: bool,
    /// Whether this release is marked as a prerelease.
    #[serde(default)]
    pub prerelease: bool,
    /// Web URL of the release page on GitHub.
    #[serde(default)]
    pub html_url: String,
    /// ISO-8601 publication timestamp.
    #[serde(default)]
    pub published_at: Option<String>,
    /// Release assets attached to this release.
    #[serde(default)]
    pub assets: Vec<ReleaseAsset>,
}

/// Metadata describing an available update verified to carry both the target archive and checksums.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    /// Parsed SemVer version of the new release.
    pub version: semver::Version,
    /// Raw Git tag name of the release.
    pub tag_name: String,
    /// Optional human-readable release title.
    pub release_name: Option<String>,
    /// Optional Markdown release notes.
    pub release_notes: Option<String>,
    /// URL of the GitHub release page.
    pub html_url: String,
    /// Optional publication timestamp.
    pub published_at: Option<String>,
    /// Whether the release is a prerelease.
    pub prerelease: bool,
    /// Target platform selected for this update.
    pub target: PlatformTarget,
    /// Matched archive asset for `target`.
    pub asset: ReleaseAsset,
    /// Matched `SHA256SUMS.txt` asset for integrity verification.
    pub checksums_asset: ReleaseAsset,
}

/// Outcome of checking GitHub Releases for a newer Astralis version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateCheckResult {
    /// Installed version is equal to or newer than the latest eligible release.
    UpToDate {
        current_version: semver::Version,
        latest_version: semver::Version,
    },
    /// A newer eligible release with matching platform archive and `SHA256SUMS.txt` is available.
    UpdateAvailable(Box<UpdateInfo>),
}

/// Parses a GitHub release tag (with optional leading `v`/`V`) into a [`semver::Version`].
///
/// Examples: `"v0.1.2"`, `"0.1.2"`, `"v0.2.0-beta.1"`, `"V1.0.0+build.42"`.
pub fn parse_version_tag(tag: &str) -> Result<semver::Version> {
    let trimmed = tag.trim();
    let without_prefix = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    semver::Version::parse(without_prefix).map_err(|source| UpdaterError::InvalidVersionTag {
        tag: tag.to_string(),
        source,
    })
}

/// Finds the matching platform archive asset and `SHA256SUMS.txt` asset in a [`GitHubRelease`].
pub fn select_release_assets(
    release: &GitHubRelease,
    target: PlatformTarget,
) -> Result<(ReleaseAsset, ReleaseAsset)> {
    let primary_name = target.expected_asset_name(&release.tag_name);

    // Secondary fallback only swaps the leading `v` on the tag (still strictly matching target & ext).
    let alternate_name = release
        .tag_name
        .strip_prefix('v')
        .or_else(|| release.tag_name.strip_prefix('V'))
        .map(|stripped| target.expected_asset_name(stripped))
        .unwrap_or_else(|| target.expected_asset_name(&format!("v{}", release.tag_name)));

    let platform_asset = release
        .assets
        .iter()
        .find(|a| a.name == primary_name)
        .or_else(|| release.assets.iter().find(|a| a.name == alternate_name))
        .cloned()
        .ok_or_else(|| UpdaterError::MissingPlatformAsset {
            tag: release.tag_name.clone(),
            asset_name: primary_name,
        })?;

    let checksums_asset = release
        .assets
        .iter()
        .find(|a| a.name == SHA256SUMS_ASSET_NAME)
        .cloned()
        .ok_or_else(|| UpdaterError::MissingChecksumsAsset {
            tag: release.tag_name.clone(),
            manifest_name: SHA256SUMS_ASSET_NAME.to_string(),
        })?;

    Ok((platform_asset, checksums_asset))
}

/// Selects the highest-versioned eligible release from a list of GitHub releases.
pub fn select_best_release(
    releases: &[GitHubRelease],
    allow_prerelease: bool,
) -> Result<(&GitHubRelease, semver::Version)> {
    let mut best: Option<(&GitHubRelease, semver::Version)> = None;

    for release in releases {
        if release.draft {
            continue;
        }
        let Ok(version) = parse_version_tag(&release.tag_name) else {
            continue;
        };
        let is_prerelease = release.prerelease || !version.pre.is_empty();
        if is_prerelease && !allow_prerelease {
            continue;
        }

        let is_newer = match &best {
            None => true,
            Some((_, best_ver)) => version > *best_ver,
        };
        if is_newer {
            best = Some((release, version));
        }
    }

    best.ok_or(UpdaterError::NoReleaseFound)
}

/// Compares a candidate [`GitHubRelease`] against `current_version` and extracts platform assets if newer.
pub fn evaluate_release(
    release: &GitHubRelease,
    current_version: &semver::Version,
    target: PlatformTarget,
    allow_prerelease: bool,
) -> Result<UpdateCheckResult> {
    if release.draft {
        return Err(UpdaterError::NoReleaseFound);
    }

    let latest_version = parse_version_tag(&release.tag_name)?;
    let is_prerelease = release.prerelease || !latest_version.pre.is_empty();
    if is_prerelease && !allow_prerelease {
        return Err(UpdaterError::NoReleaseFound);
    }

    if latest_version <= *current_version {
        return Ok(UpdateCheckResult::UpToDate {
            current_version: current_version.clone(),
            latest_version,
        });
    }

    let (asset, checksums_asset) = select_release_assets(release, target)?;

    Ok(UpdateCheckResult::UpdateAvailable(Box::new(UpdateInfo {
        version: latest_version,
        tag_name: release.tag_name.clone(),
        release_name: release.name.clone(),
        release_notes: release.body.clone(),
        html_url: release.html_url.clone(),
        published_at: release.published_at.clone(),
        prerelease: is_prerelease,
        target,
        asset,
        checksums_asset,
    })))
}

/// Async and blocking client for discovering, downloading, and verifying Astralis updates.
#[derive(Debug, Clone)]
pub struct AutoUpdater {
    config: UpdateConfig,
    target: PlatformTarget,
    api_origin: String,
    allow_insecure_http: bool,
    client: HttpsClient,
}

impl AutoUpdater {
    /// Creates a new [`AutoUpdater`] targeting the currently running host platform.
    pub fn new(config: UpdateConfig) -> Result<Self> {
        let target = PlatformTarget::current()?;
        Self::with_target(config, target)
    }

    /// Creates a new [`AutoUpdater`] targeting an explicit [`PlatformTarget`].
    pub fn with_target(config: UpdateConfig, target: PlatformTarget) -> Result<Self> {
        let parsed_base = Url::parse(&config.api_base_url).map_err(|e| UpdaterError::InvalidUrl {
            url: config.api_base_url.clone(),
            reason: e.to_string(),
        })?;

        let allow_insecure_http = match parsed_base.scheme() {
            "https" => false,
            "http" => true,
            other => {
                return Err(UpdaterError::InvalidUrl {
                    url: config.api_base_url.clone(),
                    reason: format!("unsupported URL scheme '{other}'"),
                });
            }
        };

        let api_origin = parsed_base.origin().ascii_serialization();
        let client = build_https_client(&config.api_base_url)?;

        Ok(Self {
            config,
            target,
            api_origin,
            allow_insecure_http,
            client,
        })
    }

    /// Returns the updater configuration.
    pub fn config(&self) -> &UpdateConfig {
        &self.config
    }

    /// Returns the configured [`PlatformTarget`].
    pub fn target(&self) -> PlatformTarget {
        self.target
    }

    /// Queries GitHub Releases asynchronously to determine whether a newer version is available.
    ///
    /// Uses `/repos/{owner}/{repo}/releases/latest` for stable releases or
    /// `/repos/{owner}/{repo}/releases` when `config.allow_prerelease` is `true`.
    /// Follows up to [`MAX_REDIRECTS`] (5) HTTP `301`/`302`/`307`/`308` redirects and
    /// requires both the matching platform archive asset and `SHA256SUMS.txt`.
    pub async fn check_for_update(&self) -> Result<UpdateCheckResult> {
        self.check_for_update_with_client(&self.client).await
    }

    /// Synchronous convenience wrapper around [`Self::check_for_update`] for CLI or UI threads.
    ///
    /// Spins up a lightweight single-threaded Tokio runtime (using a scoped OS thread if called
    /// from inside an already-running Tokio runtime so it never panics).
    pub fn check_for_update_blocking(&self) -> Result<UpdateCheckResult> {
        let updater = self.clone();
        run_on_blocking_runtime(&self.config.api_base_url, async move {
            let client = build_https_client(&updater.config.api_base_url)?;
            updater.check_for_update_with_client(&client).await
        })
    }

    async fn check_for_update_with_client(&self, client: &HttpsClient) -> Result<UpdateCheckResult> {
        let base = self.config.api_base_url.trim_end_matches('/');
        let endpoint = if self.config.allow_prerelease {
            format!(
                "{base}/repos/{}/{}/releases",
                self.config.repo_owner, self.config.repo_name
            )
        } else {
            format!(
                "{base}/repos/{}/{}/releases/latest",
                self.config.repo_owner, self.config.repo_name
            )
        };

        let body = match self
            .fetch_bytes_with_client(client, &endpoint, "application/vnd.github+json")
            .await
        {
            Ok(bytes) => bytes,
            Err(UpdaterError::HttpStatus { status: 404, .. }) => {
                return Err(UpdaterError::NoReleaseFound);
            }
            Err(err) => return Err(err),
        };

        if self.config.allow_prerelease {
            let releases: Vec<GitHubRelease> = serde_json::from_slice(&body)?;
            let (best_release, _) = select_best_release(&releases, true)?;
            evaluate_release(
                best_release,
                &self.config.current_version,
                self.target,
                true,
            )
        } else {
            let release: GitHubRelease = serde_json::from_slice(&body)?;
            evaluate_release(
                &release,
                &self.config.current_version,
                self.target,
                false,
            )
        }
    }

    pub(crate) fn client(&self) -> &HttpsClient {
        &self.client
    }

    pub(crate) fn validate_url(&self, url: &Url) -> Result<()> {
        match url.scheme() {
            "https" => Ok(()),
            "http" if self.allow_insecure_http => Ok(()),
            "http" => Err(UpdaterError::InsecureUrl {
                url: url.to_string(),
            }),
            other => Err(UpdaterError::InvalidUrl {
                url: url.to_string(),
                reason: format!("unsupported URL scheme '{other}'"),
            }),
        }
    }

    async fn send_get_following_redirects(
        &self,
        client: &HttpsClient,
        initial_url: &str,
        accept: &str,
        timeout: Duration,
    ) -> Result<(Url, http::Response<Incoming>)> {
        let mut current_url = Url::parse(initial_url).map_err(|e| UpdaterError::InvalidUrl {
            url: initial_url.to_string(),
            reason: e.to_string(),
        })?;
        self.validate_url(&current_url)?;

        let mut redirects_followed = 0usize;

        loop {
            let uri: http::Uri =
                current_url
                    .as_str()
                    .parse()
                    .map_err(|e: http::uri::InvalidUri| UpdaterError::InvalidUrl {
                        url: current_url.to_string(),
                        reason: e.to_string(),
                    })?;

            let mut builder = Request::builder()
                .method(http::Method::GET)
                .uri(uri)
                .header(header::USER_AGENT, &self.config.user_agent)
                .header(header::ACCEPT, accept);

            // Only attach GitHub API version header when talking to the configured API origin.
            if current_url.origin().ascii_serialization() == self.api_origin {
                builder = builder.header("X-GitHub-Api-Version", "2022-11-28");
            }

            let req = builder
                .body(Empty::<Bytes>::new())
                .map_err(|e| UpdaterError::HttpRequest {
                    url: current_url.to_string(),
                    reason: e.to_string(),
                })?;

            let resp = tokio::time::timeout(timeout, client.request(req))
                .await
                .map_err(|_| UpdaterError::HttpRequest {
                    url: current_url.to_string(),
                    reason: format!("request timed out after {}s", timeout.as_secs()),
                })?
                .map_err(|e| UpdaterError::HttpRequest {
                    url: current_url.to_string(),
                    reason: e.to_string(),
                })?;

            let status = resp.status();
            if matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                if redirects_followed >= MAX_REDIRECTS {
                    return Err(UpdaterError::TooManyRedirects {
                        limit: MAX_REDIRECTS,
                        url: current_url.to_string(),
                    });
                }

                let location = resp
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| UpdaterError::MissingRedirectLocation {
                        status: status.as_u16(),
                        url: current_url.to_string(),
                    })?;

                let next_url =
                    current_url
                        .join(location)
                        .map_err(|e| UpdaterError::InvalidUrl {
                            url: location.to_string(),
                            reason: e.to_string(),
                        })?;
                self.validate_url(&next_url)?;

                current_url = next_url;
                redirects_followed += 1;
                continue;
            }

            if !status.is_success() {
                return Err(UpdaterError::HttpStatus {
                    status: status.as_u16(),
                    url: current_url.to_string(),
                });
            }

            return Ok((current_url, resp));
        }
    }

    pub(crate) async fn fetch_bytes_with_client(
        &self,
        client: &HttpsClient,
        url: &str,
        accept: &str,
    ) -> Result<Vec<u8>> {
        let (final_url, resp) = self
            .send_get_following_redirects(client, url, accept, METADATA_TIMEOUT)
            .await?;

        let mut body = resp.into_body();
        let mut collected = Vec::new();

        while let Some(frame_res) = tokio::time::timeout(METADATA_TIMEOUT, body.frame())
            .await
            .map_err(|_| UpdaterError::HttpRequest {
                url: final_url.to_string(),
                reason: "timed out reading response body".to_string(),
            })?
        {
            let frame = frame_res.map_err(|e| UpdaterError::HttpRequest {
                url: final_url.to_string(),
                reason: e.to_string(),
            })?;
            if let Some(chunk) = frame.data_ref() {
                let new_len = collected.len() as u64 + chunk.len() as u64;
                if new_len > MAX_METADATA_BYTES {
                    return Err(UpdaterError::ResponseTooLarge {
                        url: final_url.to_string(),
                        limit: MAX_METADATA_BYTES,
                    });
                }
                collected.extend_from_slice(chunk);
            }
        }

        Ok(collected)
    }

    pub(crate) async fn download_to_file_with_client(
        &self,
        client: &HttpsClient,
        url: &str,
        dest_path: &Path,
    ) -> Result<u64> {
        let (final_url, resp) = self
            .send_get_following_redirects(
                client,
                url,
                "application/octet-stream",
                DOWNLOAD_TIMEOUT,
            )
            .await?;

        let file = File::create(dest_path)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
        let mut body = resp.into_body();
        let mut total_written: u64 = 0;

        while let Some(frame_res) = tokio::time::timeout(DOWNLOAD_TIMEOUT, body.frame())
            .await
            .map_err(|_| UpdaterError::HttpRequest {
                url: final_url.to_string(),
                reason: "timed out streaming download body".to_string(),
            })?
        {
            let frame = frame_res.map_err(|e| UpdaterError::HttpRequest {
                url: final_url.to_string(),
                reason: e.to_string(),
            })?;
            if let Some(chunk) = frame.data_ref() {
                total_written += chunk.len() as u64;
                if total_written > MAX_ARCHIVE_BYTES {
                    drop(writer);
                    let _ = std::fs::remove_file(dest_path);
                    return Err(UpdaterError::ResponseTooLarge {
                        url: final_url.to_string(),
                        limit: MAX_ARCHIVE_BYTES,
                    });
                }
                writer.write_all(chunk)?;
            }
        }

        writer.flush()?;
        Ok(total_written)
    }
}

pub(crate) fn build_https_client(context_url: &str) -> Result<HttpsClient> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let builder = match hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(provider.clone())
    {
        Ok(b) => b,
        Err(_) => hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(provider)
            .map_err(|e| UpdaterError::HttpRequest {
                url: context_url.to_string(),
                reason: format!("TLS provider initialization failed: {e}"),
            })?,
    };
    let https = builder
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();

    Ok(Client::builder(TokioExecutor::new()).build::<_, Empty<Bytes>>(https))
}

pub(crate) fn run_on_blocking_runtime<F, T>(context_url: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    let exec = move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(fut)
    };

    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|scope| {
            scope
                .spawn(exec)
                .join()
                .map_err(|_| UpdaterError::HttpRequest {
                    url: context_url.to_string(),
                    reason: "blocking updater worker thread panicked".to_string(),
                })?
        })
    } else {
        exec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_release(tag: &str, prerelease: bool, draft: bool) -> GitHubRelease {
        GitHubRelease {
            tag_name: tag.to_string(),
            name: Some(format!("Astralis {tag}")),
            body: Some("Release notes".to_string()),
            draft,
            prerelease,
            html_url: format!("https://github.com/jackie1218/Astralis/releases/tag/{tag}"),
            published_at: Some("2026-12-28T00:00:00Z".to_string()),
            assets: vec![
                ReleaseAsset {
                    name: format!("astralis-{tag}-linux-x86_64.tar.gz"),
                    browser_download_url: format!(
                        "https://example.invalid/astralis-{tag}-linux-x86_64.tar.gz"
                    ),
                    size: 1024,
                    content_type: Some("application/gzip".to_string()),
                },
                ReleaseAsset {
                    name: format!("astralis-{tag}-macos-aarch64.tar.gz"),
                    browser_download_url: format!(
                        "https://example.invalid/astralis-{tag}-macos-aarch64.tar.gz"
                    ),
                    size: 1024,
                    content_type: Some("application/gzip".to_string()),
                },
                ReleaseAsset {
                    name: format!("astralis-{tag}-windows-x86_64.zip"),
                    browser_download_url: format!(
                        "https://example.invalid/astralis-{tag}-windows-x86_64.zip"
                    ),
                    size: 1024,
                    content_type: Some("application/zip".to_string()),
                },
                ReleaseAsset {
                    name: SHA256SUMS_ASSET_NAME.to_string(),
                    browser_download_url: "https://example.invalid/SHA256SUMS.txt".to_string(),
                    size: 256,
                    content_type: Some("text/plain".to_string()),
                },
            ],
        }
    }

    #[test]
    fn parses_version_tags_with_and_without_v_prefix() {
        assert_eq!(
            parse_version_tag("v0.1.2").unwrap(),
            semver::Version::new(0, 1, 2)
        );
        assert_eq!(
            parse_version_tag("0.1.2").unwrap(),
            semver::Version::new(0, 1, 2)
        );
        assert_eq!(
            parse_version_tag("V2.3.4").unwrap(),
            semver::Version::new(2, 3, 4)
        );
        assert_eq!(
            parse_version_tag("v0.2.0-beta.1").unwrap(),
            semver::Version::parse("0.2.0-beta.1").unwrap()
        );
        assert!(matches!(
            parse_version_tag("release-next"),
            Err(UpdaterError::InvalidVersionTag { .. })
        ));
    }

    #[test]
    fn default_config_for_astralis_points_to_official_repo() {
        let v = semver::Version::new(0, 1, 0);
        let cfg = UpdateConfig::for_astralis(v.clone());
        assert_eq!(cfg.repo_owner, "jackie1218");
        assert_eq!(cfg.repo_name, "Astralis");
        assert_eq!(cfg.api_base_url, "https://api.github.com");
        assert_eq!(cfg.current_version, v);
        assert!(!cfg.allow_prerelease);
        assert!(cfg.user_agent.contains("Astralis"));
    }

    #[test]
    fn semver_comparison_update_available_up_to_date_and_prereleases() {
        let r020 = sample_release("v0.2.0", false, false);

        // v0.1.0 -> v0.2.0: update available
        let res = evaluate_release(
            &r020,
            &semver::Version::new(0, 1, 0),
            PlatformTarget::LinuxX86_64,
            false,
        )
        .unwrap();
        match res {
            UpdateCheckResult::UpdateAvailable(info) => {
                assert_eq!(info.version, semver::Version::new(0, 2, 0));
                assert_eq!(info.asset.name, "astralis-v0.2.0-linux-x86_64.tar.gz");
                assert_eq!(info.checksums_asset.name, "SHA256SUMS.txt");
            }
            other => panic!("expected UpdateAvailable, got {other:?}"),
        }

        // v0.2.0 -> v0.2.0: up to date
        let up_to_date = evaluate_release(
            &r020,
            &semver::Version::new(0, 2, 0),
            PlatformTarget::LinuxX86_64,
            false,
        )
        .unwrap();
        assert!(matches!(
            up_to_date,
            UpdateCheckResult::UpToDate {
                current_version,
                latest_version
            } if current_version == semver::Version::new(0, 2, 0)
                && latest_version == semver::Version::new(0, 2, 0)
        ));

        // Prerelease ordering: v0.2.0-beta.2 > v0.2.0-beta.1 > v0.1.0, drafts skipped
        let releases = vec![
            sample_release("v0.3.0", false, true), // draft: ignored
            sample_release("v0.2.0-beta.1", true, false),
            sample_release("v0.2.0-beta.2", true, false),
            sample_release("v0.1.5", false, false),
        ];

        let (best_stable, best_stable_ver) = select_best_release(&releases, false).unwrap();
        assert_eq!(best_stable.tag_name, "v0.1.5");
        assert_eq!(best_stable_ver, semver::Version::new(0, 1, 5));

        let (best_pre, best_pre_ver) = select_best_release(&releases, true).unwrap();
        assert_eq!(best_pre.tag_name, "v0.2.0-beta.2");
        assert_eq!(
            best_pre_ver,
            semver::Version::parse("0.2.0-beta.2").unwrap()
        );
    }

    #[test]
    fn platform_asset_selection_across_linux_macos_windows() {
        let rel = sample_release("v1.0.0", false, false);

        let (linux_asset, sums) = select_release_assets(&rel, PlatformTarget::LinuxX86_64).unwrap();
        assert_eq!(linux_asset.name, "astralis-v1.0.0-linux-x86_64.tar.gz");
        assert_eq!(sums.name, "SHA256SUMS.txt");

        let (macos_asset, _) = select_release_assets(&rel, PlatformTarget::MacosAarch64).unwrap();
        assert_eq!(macos_asset.name, "astralis-v1.0.0-macos-aarch64.tar.gz");

        let (win_asset, _) = select_release_assets(&rel, PlatformTarget::WindowsX86_64).unwrap();
        assert_eq!(win_asset.name, "astralis-v1.0.0-windows-x86_64.zip");

        // Missing platform asset fails explicitly
        let err = select_release_assets(&rel, PlatformTarget::LinuxAarch64).unwrap_err();
        assert!(matches!(err, UpdaterError::MissingPlatformAsset { .. }));

        // Missing SHA256SUMS.txt fails explicitly
        let mut rel_no_sums = rel.clone();
        rel_no_sums
            .assets
            .retain(|a| a.name != SHA256SUMS_ASSET_NAME);
        let err = select_release_assets(&rel_no_sums, PlatformTarget::LinuxX86_64).unwrap_err();
        assert!(matches!(err, UpdaterError::MissingChecksumsAsset { .. }));
    }

    #[test]
    fn https_config_rejects_http_downgrade_urls() {
        let cfg = UpdateConfig::for_astralis(semver::Version::new(0, 1, 0));
        let updater = AutoUpdater::with_target(cfg, PlatformTarget::LinuxX86_64).unwrap();

        let https_url = Url::parse("https://objects.githubusercontent.com/file.tar.gz").unwrap();
        updater.validate_url(&https_url).unwrap();

        let http_url = Url::parse("http://evil.example/file.tar.gz").unwrap();
        assert!(matches!(
            updater.validate_url(&http_url),
            Err(UpdaterError::InsecureUrl { .. })
        ));
    }
}
