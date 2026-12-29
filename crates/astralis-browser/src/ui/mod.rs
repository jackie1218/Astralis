//! Cross-platform desktop browser GUI built on `winit 0.30`, `egui 0.38`, `egui_glow 0.38`,
//! and Servo's `WindowRenderingContext` / `OffscreenRenderingContext`.

pub mod app;
pub mod autofill;
pub mod chrome;
pub mod context_menu;
pub mod devtools;
pub mod file_dialog;
pub mod first_run;
pub mod icons;
pub mod input;
pub mod qr;
pub mod tls_inspect;

use anyhow::Result;

use crate::cli::CliArgs;

/// Launches the headed desktop Astralis browser window and runs the native OS event loop.
pub fn run_desktop(cli: CliArgs) -> Result<()> {
    app::run_desktop_app(cli)
}
