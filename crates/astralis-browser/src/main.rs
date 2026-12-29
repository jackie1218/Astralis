//! Astralis Browser binary entrypoint (`astralis`).

use std::env;
use std::process::ExitCode;

use anyhow::{Context, Result};
use astralis_browser::cli::{CliArgs, extract_content_process_token};
use astralis_browser::headless::run_headless_cli;
use astralis_browser::profile::BrowserProfile;
use astralis_browser::ui::run_desktop;
use astralis_updater::{
    AutoUpdater, UpdateCheckResult, UpdateConfig, apply_update, cleanup_old_binary,
    current_update_target_path,
};
use astralis_vault::ImportOptions;
use clap::Parser;
use log::warn;
use servo_allocator as _;

fn main() -> ExitCode {
    // 1. Install aws-lc-rs as the default rustls crypto provider before any TLS or Servo init.
    astralis_browser::init_crypto();

    // 2. Clean up leftover `.old` updater backups from a previous self-update (notably on Windows).
    if let Ok(exe) = current_update_target_path()
        && let Err(err) = cleanup_old_binary(&exe)
    {
        eprintln!("warning: failed to clean up previous binary backup: {err}");
    }

    // 3. Handle Servo multiprocess content-process bootstrap FIRST before CLI/GUI initialization.
    if let Some(token) = extract_content_process_token(env::args().skip(1)) {
        #[cfg(feature = "multiprocess")]
        {
            servo::run_content_process(token, servo::ContentProcessParameters::default());
            return ExitCode::SUCCESS;
        }
        #[cfg(not(feature = "multiprocess"))]
        {
            let _ = token;
            eprintln!("error: astralis was built without the 'multiprocess' feature");
            return ExitCode::FAILURE;
        }
    }

    // 4. Parse CLI flags and initialize logging.
    let cli = CliArgs::parse();
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("warn,usvg=error"),
    )
    .try_init();

    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("astralis error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: CliArgs) -> Result<()> {
    // Sub-action: check GitHub Releases for updates.
    if cli.check_update {
        let ver = semver::Version::parse(astralis_browser::VERSION)
            .context("invalid embedded Astralis version")?;
        let updater = AutoUpdater::new(UpdateConfig::for_astralis(ver))?;
        match updater.check_for_update_blocking()? {
            UpdateCheckResult::UpToDate {
                current_version,
                latest_version,
            } => {
                println!("Astralis v{current_version} is up to date (latest: v{latest_version}).");
            }
            UpdateCheckResult::UpdateAvailable(info) => {
                println!(
                    "Update available: {} (v{}) — asset: {} ({})",
                    info.tag_name, info.version, info.asset.name, info.html_url
                );
            }
        }
        return Ok(());
    }

    // Sub-action: download, SHA-256 verify, and atomically apply update.
    if cli.update {
        let ver = semver::Version::parse(astralis_browser::VERSION)
            .context("invalid embedded Astralis version")?;
        let updater = AutoUpdater::new(UpdateConfig::for_astralis(ver))?;
        match updater.check_for_update_blocking()? {
            UpdateCheckResult::UpToDate {
                current_version,
                latest_version,
            } => {
                println!("Astralis v{current_version} is already up to date (latest: v{latest_version}).");
            }
            UpdateCheckResult::UpdateAvailable(info) => {
                println!("Downloading {} ({})...", info.tag_name, info.asset.name);
                let staging = tempfile::TempDir::new()?;
                let verified = updater.download_and_verify_blocking(&info, staging.path())?;
                println!("Verified SHA-256: {}", verified.sha256);
                let exe = current_update_target_path()
                    .context("failed to determine current executable or AppImage path")?;
                let applied = apply_update(&verified, &exe)?;
                println!(
                    "Updated Astralis to v{} at {}.",
                    applied.version,
                    applied.target_exe.display()
                );
            }
        }
        return Ok(());
    }

    // Sub-action: import passwords into encrypted `.avault` profile vault.
    if let Some(import_path) = &cli.import_passwords {
        let profile = BrowserProfile::from_cli(&cli)?;
        let report = profile.import_passwords_from_file(import_path, &ImportOptions::default())?;
        println!(
            "Imported passwords from '{}' (format: {:?}): {} imported, {} updated, {} skipped, {} failed.",
            import_path.display(),
            report.format_detected,
            report.imported,
            report.updated,
            report.skipped,
            report.failed
        );
        for warning in &report.warnings {
            warn!("import warning: {warning}");
        }
        profile.shutdown();
        return Ok(());
    }

    // Sub-action: headless mode (--headless / -z / --dump-dom / --screenshot / -o).
    if cli.should_run_headless() {
        return run_headless_cli(cli);
    }

    // Default: launch native desktop GUI window.
    run_desktop(cli)
}
