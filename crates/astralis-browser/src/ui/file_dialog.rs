//! Cross-platform non-blocking native OS file picker and save dialogs for Astralis.
//!
//! Uses [`rfd::AsyncFileDialog`] parented to the active `winit` window so macOS attaches a
//! non-blocking Cocoa sheet (`beginSheetModalForWindow:`), Windows opens COM STA dialogs
//! parented to the `HWND`, and Linux uses XDG Desktop Portal (`libdbus` / `zenity`) with a
//! graceful `kdialog` and inline manual-path fallback on minimal window managers.

use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use winit::event_loop::EventLoopProxy;
use winit::window::Window;

use crate::ui::app::AstralisEvent;

/// Logical action associated with a native file or folder dialog request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDialogKind {
    ImportPasswords,
    ExportPasswordsCsv,
    ExportVaultAvault,
    ExportVaultJson,
    ImportBookmarksHtml,
    ExportBookmarksHtml,
    FirstRunImportFile,
    LoadExtensionFile,
    LoadExtensionFolder,
    PickWidevineCdm,
    SavePageAs,
    SaveImageAs,
    SavePdf,
    SaveQrPng,
    SaveDownload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialogMode {
    PickFile,
    SaveFile,
    PickFolder,
}

impl FileDialogKind {
    fn dialog_mode(self) -> DialogMode {
        match self {
            Self::ExportPasswordsCsv
            | Self::ExportVaultAvault
            | Self::ExportVaultJson
            | Self::ExportBookmarksHtml
            | Self::SavePageAs
            | Self::SaveImageAs
            | Self::SavePdf
            | Self::SaveQrPng
            | Self::SaveDownload => DialogMode::SaveFile,
            Self::LoadExtensionFolder => DialogMode::PickFolder,
            Self::ImportPasswords
            | Self::ImportBookmarksHtml
            | Self::FirstRunImportFile
            | Self::LoadExtensionFile
            | Self::PickWidevineCdm => DialogMode::PickFile,
        }
    }
}

/// Request emitted by `BrowserChrome` to launch a native OS file/folder dialog from `app.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDialogRequest {
    pub kind: FileDialogKind,
    pub title: String,
    pub default_file_name: Option<String>,
}

impl FileDialogRequest {
    pub fn import_passwords() -> Self {
        Self {
            kind: FileDialogKind::ImportPasswords,
            title: "Import Passwords".to_string(),
            default_file_name: None,
        }
    }

    pub fn export_passwords_csv() -> Self {
        Self {
            kind: FileDialogKind::ExportPasswordsCsv,
            title: "Export Passwords (Chrome CSV)".to_string(),
            default_file_name: Some("astralis-passwords.csv".to_string()),
        }
    }

    pub fn export_vault_avault() -> Self {
        Self {
            kind: FileDialogKind::ExportVaultAvault,
            title: "Export Encrypted Vault (.avault)".to_string(),
            default_file_name: Some("astralis-vault.avault".to_string()),
        }
    }

    pub fn export_vault_json() -> Self {
        Self {
            kind: FileDialogKind::ExportVaultJson,
            title: "Export Vault JSON".to_string(),
            default_file_name: Some("astralis-vault.json".to_string()),
        }
    }

    pub fn import_bookmarks_html() -> Self {
        Self {
            kind: FileDialogKind::ImportBookmarksHtml,
            title: "Import Bookmarks HTML".to_string(),
            default_file_name: None,
        }
    }

    pub fn export_bookmarks_html() -> Self {
        Self {
            kind: FileDialogKind::ExportBookmarksHtml,
            title: "Export Bookmarks HTML".to_string(),
            default_file_name: Some("astralis-bookmarks.html".to_string()),
        }
    }

    pub fn first_run_import_file() -> Self {
        Self {
            kind: FileDialogKind::FirstRunImportFile,
            title: "Import Chrome CSV, Vault, or Bookmarks HTML".to_string(),
            default_file_name: None,
        }
    }

    pub fn load_extension_file() -> Self {
        Self {
            kind: FileDialogKind::LoadExtensionFile,
            title: "Load Extension Package (.zip, .xpi, .crx)".to_string(),
            default_file_name: None,
        }
    }

    pub fn load_extension_folder() -> Self {
        Self {
            kind: FileDialogKind::LoadExtensionFolder,
            title: "Select Unpacked Extension Folder".to_string(),
            default_file_name: None,
        }
    }

    pub fn pick_widevine_cdm() -> Self {
        Self {
            kind: FileDialogKind::PickWidevineCdm,
            title: "Select Widevine CDM Library".to_string(),
            default_file_name: None,
        }
    }

    pub fn save_page_as(suggested_file_name: impl Into<String>) -> Self {
        Self {
            kind: FileDialogKind::SavePageAs,
            title: "Save Page As".to_string(),
            default_file_name: Some(suggested_file_name.into()),
        }
    }

    pub fn save_image_as(suggested_file_name: impl Into<String>) -> Self {
        Self {
            kind: FileDialogKind::SaveImageAs,
            title: "Save Image As".to_string(),
            default_file_name: Some(suggested_file_name.into()),
        }
    }

    pub fn save_pdf(suggested_file_name: impl Into<String>) -> Self {
        Self {
            kind: FileDialogKind::SavePdf,
            title: "Save Page as PDF".to_string(),
            default_file_name: Some(suggested_file_name.into()),
        }
    }

    pub fn save_qr_png(suggested_file_name: impl Into<String>) -> Self {
        Self {
            kind: FileDialogKind::SaveQrPng,
            title: "Save QR Code Image".to_string(),
            default_file_name: Some(suggested_file_name.into()),
        }
    }

    pub fn save_download(suggested_file_name: impl Into<String>) -> Self {
        Self {
            kind: FileDialogKind::SaveDownload,
            title: "Save Download".to_string(),
            default_file_name: Some(suggested_file_name.into()),
        }
    }
}

/// Result status returned by a native file/folder dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDialogOutcome {
    Selected(PathBuf),
    Cancelled,
    Unavailable(String),
}

/// Completed dialog payload delivered back to the `winit` event loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDialogResult {
    pub kind: FileDialogKind,
    pub outcome: FileDialogOutcome,
}

/// Maximum safe filename byte length (below 255-byte filesystem limits on Linux/macOS/Windows).
const MAX_DOWNLOAD_FILENAME_BYTES: usize = 200;

/// Sanitizes a raw suggested download filename (from `<a download>`, `Content-Disposition`,
/// or a URL path segment) into a safe, cross-platform basename.
///
/// - Strips directory prefixes and path separators (`/` and `\`).
/// - Replaces `:`, Windows-illegal characters (`< > " | ? *`), and control characters with `-`
///   (e.g. Speedometer 3.1's `speedometer-3-2026-12-29T06:20:00.123Z.json` becomes
///   `speedometer-3-2026-12-29T06-20-00.123Z.json`).
/// - Guards against empty names, `.`, `..`, leading/trailing dots, and Windows reserved device
///   names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
/// - Appends an extension inferred from `mime_type` when the sanitized filename lacks one.
pub fn sanitize_download_filename(raw: &str, mime_type: Option<&str>) -> String {
    // Take only the final non-empty path component so traversal prefixes (`../../`) cannot leak.
    let base_segment = raw
        .trim()
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or("");

    let mut cleaned = String::with_capacity(base_segment.len());
    for ch in base_segment.chars() {
        if matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || ch.is_control() {
            cleaned.push('-');
        } else {
            cleaned.push(ch);
        }
    }

    // Trim whitespace and leading/trailing dots so hidden-dot names, `.`, and `..` cannot slip through.
    let trimmed = cleaned
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' '])
        .trim();

    let mut name = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "download".to_string()
    } else {
        trimmed.to_string()
    };

    // Guard Windows reserved device names (including with extensions, e.g. `CON.txt`, `nul.json`).
    let first_dot_stem = name.split('.').next().unwrap_or("").trim();
    if is_windows_reserved_name(first_dot_stem) {
        name.insert(0, '_');
    }

    // Append MIME-inferred extension when the filename does not already carry a real extension.
    if !has_effective_extension(&name)
        && let Some(ext) = mime_type.and_then(extension_for_mime_type)
    {
        name.push('.');
        name.push_str(ext);
    }

    truncate_filename_utf8(name, MAX_DOWNLOAD_FILENAME_BYTES)
}

/// Returns a collision-free download destination path inside `dir` for `filename`.
///
/// If `<dir>/<safe_filename>` already exists, tries `<stem> (1).<ext>`, `<stem> (2).<ext>`, etc.
/// Used as a safe auto-save fallback in headless runs or environments without a native save dialog.
pub fn unique_download_path(dir: &Path, filename: &str) -> PathBuf {
    let safe_name = sanitize_download_filename(filename, None);
    let direct = dir.join(&safe_name);
    if !direct.exists() {
        return direct;
    }

    let (stem, ext) = split_stem_and_extension(&safe_name);
    for idx in 1u32..=10_000 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let candidate = dir.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }

    let suffix = uuid::Uuid::new_v4().simple();
    let fallback_name = match ext {
        Some(e) => format!("{stem}-{suffix}.{e}"),
        None => format!("{stem}-{suffix}"),
    };
    dir.join(fallback_name)
}

fn is_windows_reserved_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn split_stem_and_extension(filename: &str) -> (&str, Option<&str>) {
    if let Some(dot_idx) = filename.rfind('.')
        && dot_idx > 0
        && dot_idx + 1 < filename.len()
    {
        let ext = &filename[dot_idx + 1..];
        if is_valid_extension_token(ext) {
            return (&filename[..dot_idx], Some(ext));
        }
    }
    (filename, None)
}

fn is_valid_extension_token(ext: &str) -> bool {
    !ext.is_empty()
        && ext.len() <= 12
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        && ext.bytes().any(|b| b.is_ascii_alphabetic())
}

fn has_effective_extension(filename: &str) -> bool {
    let (_, Some(ext)) = split_stem_and_extension(filename) else {
        return false;
    };
    // Avoid mistaking ISO-8601 UTC millisecond suffixes like `.123Z` for a file extension.
    let bytes = ext.as_bytes();
    !(bytes.len() >= 2
        && matches!(bytes.last(), Some(b'Z' | b'z'))
        && bytes[..bytes.len() - 1].iter().all(u8::is_ascii_digit))
}

fn extension_for_mime_type(raw_mime: &str) -> Option<&'static str> {
    let essence = raw_mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if essence.is_empty() || essence == "application/octet-stream" {
        return None;
    }
    let mapped = match essence.as_str() {
        "application/json" | "text/json" => Some("json"),
        "text/csv" | "application/csv" => Some("csv"),
        "text/plain" => Some("txt"),
        "text/html" | "application/xhtml+xml" => Some("html"),
        "text/css" => Some("css"),
        "text/javascript" | "application/javascript" => Some("js"),
        "text/markdown" => Some("md"),
        "application/pdf" => Some("pdf"),
        "application/zip" | "application/x-zip-compressed" => Some("zip"),
        "application/gzip" | "application/x-gzip" => Some("gz"),
        "application/x-tar" => Some("tar"),
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/webp" => Some("webp"),
        "image/gif" => Some("gif"),
        "image/svg+xml" => Some("svg"),
        "image/x-icon" | "image/vnd.microsoft.icon" => Some("ico"),
        "audio/mpeg" => Some("mp3"),
        "audio/wav" | "audio/x-wav" => Some("wav"),
        "video/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "application/wasm" => Some("wasm"),
        "application/xml" | "text/xml" => Some("xml"),
        other if other.ends_with("+json") => Some("json"),
        other if other.ends_with("+xml") => Some("xml"),
        _ => None,
    };
    if mapped.is_some() {
        return mapped;
    }
    mime_guess::get_mime_extensions_str(&essence)
        .and_then(|exts| exts.first().copied())
        .filter(|ext| is_valid_extension_token(ext))
}

fn truncate_filename_utf8(name: String, max_bytes: usize) -> String {
    if name.len() <= max_bytes {
        return name;
    }
    let (stem, ext) = split_stem_and_extension(&name);
    let suffix_len = ext.map_or(0, |e| e.len() + 1);
    if suffix_len < max_bytes {
        let max_stem = max_bytes - suffix_len;
        let mut end = 0;
        for (idx, ch) in stem.char_indices() {
            let next = idx + ch.len_utf8();
            if next > max_stem {
                break;
            }
            end = next;
        }
        let clipped = stem[..end].trim_end_matches(['.', ' ']);
        let safe_stem = if clipped.is_empty() {
            "download"
        } else {
            clipped
        };
        match ext {
            Some(e) => format!("{safe_stem}.{e}"),
            None => safe_stem.to_string(),
        }
    } else {
        let mut end = 0;
        for (idx, ch) in name.char_indices() {
            let next = idx + ch.len_utf8();
            if next > max_bytes {
                break;
            }
            end = next;
        }
        name[..end].to_string()
    }
}

fn default_initial_directory(kind: FileDialogKind) -> Option<PathBuf> {
    match kind {
        FileDialogKind::SaveDownload => dirs::download_dir().or_else(dirs::home_dir),
        _ => dirs::home_dir(),
    }
}

/// Derives a native dialog filter `(label, extensions)` dynamically from a suggested filename.
///
/// Never returns `"*"` so macOS `NSSavePanel::setAllowedFileTypes` stays safe.
fn download_filter_for_filename(default_file_name: Option<&str>) -> Option<(String, Vec<String>)> {
    let raw = default_file_name?.trim();
    let (_, ext_raw) = split_stem_and_extension(raw);
    let ext = ext_raw?.to_ascii_lowercase();
    if !is_valid_extension_token(&ext) {
        return None;
    }

    let (label, exts): (String, Vec<&str>) = match ext.as_str() {
        "json" => ("JSON File (*.json)".to_string(), vec!["json"]),
        "csv" => ("CSV File (*.csv)".to_string(), vec!["csv"]),
        "txt" => ("Text File (*.txt)".to_string(), vec!["txt"]),
        "pdf" => ("PDF Document (*.pdf)".to_string(), vec!["pdf"]),
        "zip" => ("ZIP Archive (*.zip)".to_string(), vec!["zip"]),
        "gz" => ("Gzip Archive (*.gz)".to_string(), vec!["gz"]),
        "tar" => ("TAR Archive (*.tar)".to_string(), vec!["tar"]),
        "png" => ("PNG Image (*.png)".to_string(), vec!["png"]),
        "jpg" | "jpeg" => (
            "JPEG Image (*.jpg, *.jpeg)".to_string(),
            vec!["jpg", "jpeg"],
        ),
        "webp" => ("WebP Image (*.webp)".to_string(), vec!["webp"]),
        "gif" => ("GIF Image (*.gif)".to_string(), vec!["gif"]),
        "svg" => ("SVG Image (*.svg)".to_string(), vec!["svg"]),
        "html" | "htm" => (
            "Webpage HTML (*.html, *.htm)".to_string(),
            vec!["html", "htm"],
        ),
        "xml" => ("XML File (*.xml)".to_string(), vec!["xml"]),
        "md" => ("Markdown File (*.md)".to_string(), vec!["md"]),
        "js" | "mjs" => (
            "JavaScript File (*.js, *.mjs)".to_string(),
            vec!["js", "mjs"],
        ),
        "css" => ("CSS Stylesheet (*.css)".to_string(), vec!["css"]),
        "mp4" => ("MP4 Video (*.mp4)".to_string(), vec!["mp4"]),
        "webm" => ("WebM Video (*.webm)".to_string(), vec!["webm"]),
        "mp3" => ("MP3 Audio (*.mp3)".to_string(), vec!["mp3"]),
        "wav" => ("WAV Audio (*.wav)".to_string(), vec!["wav"]),
        "wasm" => ("WebAssembly (*.wasm)".to_string(), vec!["wasm"]),
        other => (
            format!("{} File (*.{other})", other.to_ascii_uppercase()),
            vec![other],
        ),
    };

    Some((label, exts.into_iter().map(str::to_string).collect()))
}

/// Initiates a native non-blocking file dialog parented to `window` and delivers its result back
/// to the `winit` event loop via [`AstralisEvent::FileDialogCompleted`].
///
/// MUST be invoked on the main GUI thread so macOS attaches a non-blocking Cocoa sheet without
/// freezing `winit`.
pub fn spawn_file_dialog(
    window: &Window,
    req: FileDialogRequest,
    proxy: EventLoopProxy<AstralisEvent>,
) {
    #[cfg(target_os = "linux")]
    {
        if !linux_has_xdg_portal() && find_in_path("zenity").is_none() {
            if let Some(kdialog_bin) = find_in_path("kdialog") {
                spawn_kdialog_fallback(kdialog_bin, req, proxy);
            } else {
                let _ = proxy.send_event(AstralisEvent::FileDialogCompleted(FileDialogResult {
                    kind: req.kind,
                    outcome: FileDialogOutcome::Unavailable(
                        "Native file dialog unavailable (no XDG Desktop Portal, zenity, or kdialog found). Use the manual file path field below."
                            .to_string(),
                    ),
                }));
            }
            return;
        }
    }

    let mut dialog = rfd::AsyncFileDialog::new()
        .set_title(req.title)
        .set_parent(window);

    let default_name_ref = req.default_file_name.clone();
    if let Some(default_name) = req.default_file_name {
        dialog = dialog.set_file_name(default_name);
    }
    if let Some(initial_dir) = default_initial_directory(req.kind) {
        dialog = dialog.set_directory(initial_dir);
    }
    dialog = apply_dialog_filters(dialog, req.kind, default_name_ref.as_deref());

    let kind = req.kind;
    match kind.dialog_mode() {
        DialogMode::PickFile => {
            let fut = dialog.pick_file();
            spawn_dialog_waiter(kind, fut, proxy);
        }
        DialogMode::SaveFile => {
            let fut = dialog.save_file();
            spawn_dialog_waiter(kind, fut, proxy);
        }
        DialogMode::PickFolder => {
            let fut = dialog.pick_folder();
            spawn_dialog_waiter(kind, fut, proxy);
        }
    }
}

fn apply_dialog_filters(
    mut dialog: rfd::AsyncFileDialog,
    kind: FileDialogKind,
    default_file_name: Option<&str>,
) -> rfd::AsyncFileDialog {
    match kind {
        // NEVER pass `"*"` as an extension filter on macOS (NSSavePanel::setAllowedFileTypes
        // disables regular files!). Omitting filters on macOS allows `.csv`, `.json`, `.avault`,
        // `.html`, and extensionless Chromium `Login Data` files to be picked seamlessly.
        FileDialogKind::ImportPasswords => {
            #[cfg(target_os = "macos")]
            {
                dialog
            }
            #[cfg(not(target_os = "macos"))]
            {
                dialog
                    .add_filter(
                        "Password Exports (CSV, JSON, AVault, SQLite)",
                        &["csv", "json", "avault", "db", "sqlite"],
                    )
                    .add_filter("All Files", &["*"])
            }
        }
        FileDialogKind::FirstRunImportFile => {
            #[cfg(target_os = "macos")]
            {
                dialog
            }
            #[cfg(not(target_os = "macos"))]
            {
                dialog
                    .add_filter(
                        "Browser Exports (CSV, HTML, JSON, AVault)",
                        &["csv", "html", "htm", "json", "avault"],
                    )
                    .add_filter("All Files", &["*"])
            }
        }
        FileDialogKind::ExportPasswordsCsv => dialog.add_filter("Chrome CSV (*.csv)", &["csv"]),
        FileDialogKind::ExportVaultAvault => {
            dialog.add_filter("Astralis Encrypted Vault (*.avault)", &["avault"])
        }
        FileDialogKind::ExportVaultJson => {
            dialog.add_filter("Astralis Vault JSON (*.json)", &["json"])
        }
        FileDialogKind::ImportBookmarksHtml | FileDialogKind::ExportBookmarksHtml => {
            dialog.add_filter("Bookmarks HTML (*.html, *.htm)", &["html", "htm"])
        }
        FileDialogKind::LoadExtensionFile => dialog.add_filter(
            "Extension Packages (*.zip, *.xpi, *.crx)",
            &["zip", "xpi", "crx"],
        ),
        FileDialogKind::LoadExtensionFolder => dialog,
        FileDialogKind::PickWidevineCdm => {
            #[cfg(target_os = "macos")]
            {
                dialog.add_filter("Dynamic Libraries (*.dylib)", &["dylib"])
            }
            #[cfg(target_os = "windows")]
            {
                dialog.add_filter("Dynamic Libraries (*.dll)", &["dll"])
            }
            #[cfg(not(any(target_os = "macos", target_os = "windows")))]
            {
                dialog
                    .add_filter("Shared Libraries (*.so)", &["so"])
                    .add_filter("All Files", &["*"])
            }
        }
        FileDialogKind::SavePageAs => {
            #[cfg(target_os = "macos")]
            {
                dialog.add_filter("Webpage HTML (*.html, *.htm)", &["html", "htm"])
            }
            #[cfg(not(target_os = "macos"))]
            {
                dialog
                    .add_filter("Webpage HTML (*.html, *.htm)", &["html", "htm"])
                    .add_filter("All Files", &["*"])
            }
        }
        FileDialogKind::SaveImageAs => {
            #[cfg(target_os = "macos")]
            {
                dialog.add_filter(
                    "Images (*.png, *.jpg, *.jpeg, *.webp, *.gif, *.svg)",
                    &["png", "jpg", "jpeg", "webp", "gif", "svg"],
                )
            }
            #[cfg(not(target_os = "macos"))]
            {
                dialog
                    .add_filter(
                        "Images (*.png, *.jpg, *.jpeg, *.webp, *.gif, *.svg)",
                        &["png", "jpg", "jpeg", "webp", "gif", "svg"],
                    )
                    .add_filter("All Files", &["*"])
            }
        }
        FileDialogKind::SavePdf => dialog.add_filter("PDF Document (*.pdf)", &["pdf"]),
        FileDialogKind::SaveQrPng => dialog.add_filter("PNG Image (*.png)", &["png"]),
        FileDialogKind::SaveDownload => {
            if let Some((label, exts)) = download_filter_for_filename(default_file_name) {
                dialog = dialog.add_filter(label, &exts);
            }
            // NEVER pass `"*"` on macOS; add `"All Files"` only on non-macOS platforms.
            #[cfg(not(target_os = "macos"))]
            {
                dialog = dialog.add_filter("All Files", &["*"]);
            }
            dialog
        }
    }
}

fn spawn_dialog_waiter<F>(kind: FileDialogKind, fut: F, proxy: EventLoopProxy<AstralisEvent>)
where
    F: Future<Output = Option<rfd::FileHandle>> + Send + 'static,
{
    let thread_proxy = proxy.clone();
    let spawn_res = thread::Builder::new()
        .name("astralis-file-dialog".to_string())
        .spawn(move || {
            let outcome = match block_on_future(fut) {
                Some(handle) => FileDialogOutcome::Selected(handle.path().to_path_buf()),
                None => FileDialogOutcome::Cancelled,
            };
            let _ = thread_proxy.send_event(AstralisEvent::FileDialogCompleted(FileDialogResult {
                kind,
                outcome,
            }));
        });

    if let Err(err) = spawn_res {
        let _ = proxy.send_event(AstralisEvent::FileDialogCompleted(FileDialogResult {
            kind,
            outcome: FileDialogOutcome::Unavailable(format!(
                "Failed to spawn file dialog helper thread: {err}"
            )),
        }));
    }
}

/// Minimal zero-dependency single-future executor built on `std::task::Wake` + `thread::park`.
fn block_on_future<F: Future>(fut: F) -> F::Output {
    struct ThreadWaker(Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut pinned = pin!(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => thread::park(),
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_has_xdg_portal() -> bool {
    let has_session_bus = std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
        .is_some_and(|v| !v.is_empty())
        || std::env::var_os("XDG_RUNTIME_DIR")
            .map(|d| PathBuf::from(d).join("bus"))
            .is_some_and(|p| p.exists());
    if !has_session_bus {
        return false;
    }

    let mut data_dirs: Vec<PathBuf> = Vec::new();
    if let Some(xdg_data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        data_dirs.push(PathBuf::from(xdg_data_home));
    } else if let Some(home) = dirs::home_dir() {
        data_dirs.push(home.join(".local/share"));
    }

    if let Some(xdg_data_dirs) = std::env::var_os("XDG_DATA_DIRS").filter(|v| !v.is_empty()) {
        data_dirs.extend(std::env::split_paths(&xdg_data_dirs));
    } else {
        data_dirs.push(PathBuf::from("/usr/local/share"));
        data_dirs.push(PathBuf::from("/usr/share"));
    }
    data_dirs.push(PathBuf::from("/run/current-system/sw/share"));

    data_dirs.into_iter().any(|base| {
        base.join("dbus-1/services/org.freedesktop.portal.Desktop.service")
            .is_file()
    })
}

#[cfg(target_os = "linux")]
fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn kdialog_filter(kind: FileDialogKind, default_file_name: Option<&str>) -> Option<String> {
    match kind {
        FileDialogKind::ImportPasswords => {
            Some("*.csv *.json *.avault *.db *.sqlite|Password Files\n*|All Files".to_string())
        }
        FileDialogKind::FirstRunImportFile => {
            Some("*.csv *.html *.htm *.json *.avault|Browser Exports\n*|All Files".to_string())
        }
        FileDialogKind::ExportPasswordsCsv => Some("*.csv|Chrome CSV".to_string()),
        FileDialogKind::ExportVaultAvault => Some("*.avault|Astralis Encrypted Vault".to_string()),
        FileDialogKind::ExportVaultJson => Some("*.json|Astralis Vault JSON".to_string()),
        FileDialogKind::ImportBookmarksHtml | FileDialogKind::ExportBookmarksHtml => {
            Some("*.html *.htm|Bookmarks HTML".to_string())
        }
        FileDialogKind::LoadExtensionFile => Some("*.zip *.xpi *.crx|Browser Extensions".to_string()),
        FileDialogKind::PickWidevineCdm => Some("*.so|Shared Libraries\n*|All Files".to_string()),
        FileDialogKind::LoadExtensionFolder => None,
        FileDialogKind::SavePageAs => Some("*.html *.htm|Webpage HTML\n*|All Files".to_string()),
        FileDialogKind::SaveImageAs => {
            Some("*.png *.jpg *.jpeg *.webp *.gif *.svg|Images\n*|All Files".to_string())
        }
        FileDialogKind::SavePdf => Some("*.pdf|PDF Document".to_string()),
        FileDialogKind::SaveQrPng => Some("*.png|PNG Image".to_string()),
        FileDialogKind::SaveDownload => {
            if let Some((label, exts)) = download_filter_for_filename(default_file_name) {
                let globs = exts
                    .iter()
                    .map(|e| format!("*.{e}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let short_label = label
                    .split(" (")
                    .next()
                    .unwrap_or(&label);
                Some(format!("{globs}|{short_label}\n*|All Files"))
            } else {
                Some("*|All Files".to_string())
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_kdialog_fallback(
    kdialog_bin: PathBuf,
    req: FileDialogRequest,
    proxy: EventLoopProxy<AstralisEvent>,
) {
    let kind = req.kind;
    let _ = thread::Builder::new()
        .name("astralis-kdialog".to_string())
        .spawn(move || {
            let start_dir = default_initial_directory(kind).unwrap_or_else(|| PathBuf::from("."));
            let mut cmd = std::process::Command::new(&kdialog_bin);
            cmd.arg("--title").arg(&req.title);
            match kind.dialog_mode() {
                DialogMode::PickFile => {
                    cmd.arg("--getopenfilename").arg(&start_dir);
                    if let Some(filter) = kdialog_filter(kind, req.default_file_name.as_deref()) {
                        cmd.arg(filter);
                    }
                }
                DialogMode::SaveFile => {
                    let initial = match &req.default_file_name {
                        Some(name) => start_dir.join(name),
                        None => start_dir,
                    };
                    cmd.arg("--getsavefilename").arg(&initial);
                    if let Some(filter) = kdialog_filter(kind, req.default_file_name.as_deref()) {
                        cmd.arg(filter);
                    }
                }
                DialogMode::PickFolder => {
                    cmd.arg("--getexistingdirectory").arg(&start_dir);
                }
            }

            let outcome = match cmd.output() {
                Ok(out) if out.status.success() => {
                    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if text.is_empty() {
                        FileDialogOutcome::Cancelled
                    } else {
                        FileDialogOutcome::Selected(PathBuf::from(text))
                    }
                }
                Ok(_) => FileDialogOutcome::Cancelled,
                Err(err) => FileDialogOutcome::Unavailable(format!(
                    "Failed to launch kdialog ({err}). Use the manual file path field below."
                )),
            };
            let _ = proxy.send_event(AstralisEvent::FileDialogCompleted(FileDialogResult {
                kind,
                outcome,
            }));
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_future_resolves_pending_cross_thread_future() {
        use std::sync::Mutex;

        struct DelayedReady {
            slot: Arc<Mutex<(Option<usize>, Option<Waker>)>>,
        }

        impl Future for DelayedReady {
            type Output = usize;

            fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                let mut guard = self.slot.lock().unwrap();
                if let Some(val) = guard.0.take() {
                    Poll::Ready(val)
                } else {
                    guard.1 = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        }

        let slot: Arc<Mutex<(Option<usize>, Option<Waker>)>> = Arc::new(Mutex::new((None, None)));
        let tx_slot = Arc::clone(&slot);
        let handle = thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(10));
            let mut guard = tx_slot.lock().unwrap();
            guard.0 = Some(42);
            if let Some(waker) = guard.1.take() {
                waker.wake();
            }
        });

        let result = block_on_future(DelayedReady { slot });
        handle.join().unwrap();
        assert_eq!(result, 42);
    }

    #[test]
    fn file_dialog_request_presets_have_expected_modes_and_filenames() {
        let csv_save = FileDialogRequest::export_passwords_csv();
        assert_eq!(csv_save.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(
            csv_save.default_file_name.as_deref(),
            Some("astralis-passwords.csv")
        );

        let avault_save = FileDialogRequest::export_vault_avault();
        assert_eq!(avault_save.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(
            avault_save.default_file_name.as_deref(),
            Some("astralis-vault.avault")
        );

        let ext_folder = FileDialogRequest::load_extension_folder();
        assert_eq!(ext_folder.kind.dialog_mode(), DialogMode::PickFolder);

        let pw_open = FileDialogRequest::import_passwords();
        assert_eq!(pw_open.kind.dialog_mode(), DialogMode::PickFile);

        let save_page = FileDialogRequest::save_page_as("article.html");
        assert_eq!(save_page.kind, FileDialogKind::SavePageAs);
        assert_eq!(save_page.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(save_page.default_file_name.as_deref(), Some("article.html"));

        let save_img = FileDialogRequest::save_image_as("photo.png");
        assert_eq!(save_img.kind, FileDialogKind::SaveImageAs);
        assert_eq!(save_img.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(save_img.default_file_name.as_deref(), Some("photo.png"));

        let save_pdf = FileDialogRequest::save_pdf("report.pdf");
        assert_eq!(save_pdf.kind, FileDialogKind::SavePdf);
        assert_eq!(save_pdf.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(save_pdf.default_file_name.as_deref(), Some("report.pdf"));

        let save_qr = FileDialogRequest::save_qr_png("qrcode.png");
        assert_eq!(save_qr.kind, FileDialogKind::SaveQrPng);
        assert_eq!(save_qr.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(save_qr.default_file_name.as_deref(), Some("qrcode.png"));

        let save_dl = FileDialogRequest::save_download("speedometer-3-results.json");
        assert_eq!(save_dl.kind, FileDialogKind::SaveDownload);
        assert_eq!(save_dl.kind.dialog_mode(), DialogMode::SaveFile);
        assert_eq!(
            save_dl.default_file_name.as_deref(),
            Some("speedometer-3-results.json")
        );

        #[cfg(target_os = "linux")]
        {
            assert!(kdialog_filter(FileDialogKind::SavePageAs, None).is_some());
            assert!(kdialog_filter(FileDialogKind::SaveImageAs, None).is_some());
            assert!(kdialog_filter(FileDialogKind::SavePdf, None).is_some());
            assert!(kdialog_filter(FileDialogKind::SaveQrPng, None).is_some());
            assert_eq!(
                kdialog_filter(FileDialogKind::SaveDownload, Some("metrics.json")).as_deref(),
                Some("*.json|JSON File\n*|All Files")
            );
            assert_eq!(
                kdialog_filter(FileDialogKind::SaveDownload, Some("README")).as_deref(),
                Some("*|All Files")
            );
        }
    }

    #[test]
    fn download_filter_derives_dynamic_extensions_without_wildcard() {
        let (label, exts) = download_filter_for_filename(Some("results.json")).unwrap();
        assert_eq!(label, "JSON File (*.json)");
        assert_eq!(exts, vec!["json"]);
        assert!(!exts.iter().any(|e| e == "*"));

        let (label, exts) = download_filter_for_filename(Some("export.CSV")).unwrap();
        assert_eq!(label, "CSV File (*.csv)");
        assert_eq!(exts, vec!["csv"]);

        let (label, exts) = download_filter_for_filename(Some("diagram.svg")).unwrap();
        assert_eq!(label, "SVG Image (*.svg)");
        assert_eq!(exts, vec!["svg"]);

        let (label, exts) = download_filter_for_filename(Some("Cargo.toml")).unwrap();
        assert_eq!(label, "TOML File (*.toml)");
        assert_eq!(exts, vec!["toml"]);

        assert!(download_filter_for_filename(Some("extensionless")).is_none());
        assert!(download_filter_for_filename(None).is_none());
    }

    #[test]
    fn sanitize_download_filename_handles_speedometer_colons_traversal_reserved_and_mime() {
        // Speedometer 3.1 ISO timestamp contains colons (`:`) which break Windows NTFS / macOS HFS+.
        assert_eq!(
            sanitize_download_filename(
                "speedometer-3-2026-12-29T06:20:00.123Z.json",
                Some("application/json")
            ),
            "speedometer-3-2026-12-29T06-20-00.123Z.json"
        );
        // ISO timestamp without `.json` should still infer `.json` from MIME rather than treating `.123Z` as ext.
        assert_eq!(
            sanitize_download_filename(
                "speedometer-3-2026-12-29T06:20:00.123Z",
                Some("application/json; charset=utf-8")
            ),
            "speedometer-3-2026-12-29T06-20-00.123Z.json"
        );

        // Path traversal and directory prefixes stripped cleanly.
        assert_eq!(
            sanitize_download_filename("../../etc/passwd", None),
            "passwd"
        );
        assert_eq!(
            sanitize_download_filename(r"C:\Users\alice\Downloads\report.csv", Some("text/csv")),
            "report.csv"
        );

        // Windows-illegal characters & control chars replaced with `-`.
        assert_eq!(
            sanitize_download_filename("a<b>c\"d|e?f*g\x00\n.txt", None),
            "a-b-c-d-e-f-g--.txt"
        );

        // Dot / dot-dot / empty names fall back safely to `download` (+ MIME ext when given).
        assert_eq!(sanitize_download_filename("", None), "download");
        assert_eq!(sanitize_download_filename(".", None), "download");
        assert_eq!(sanitize_download_filename("..", Some("text/csv")), "download.csv");
        assert_eq!(sanitize_download_filename("///", Some("application/pdf")), "download.pdf");

        // Windows reserved device names (with or without extensions, any case) get prefixed with `_`.
        for reserved in ["CON", "prn", "Aux.txt", "nul.json", "COM1", "com9.csv", "LPT1.pdf", "lpt9"]
        {
            let out = sanitize_download_filename(reserved, None);
            assert!(
                out.starts_with('_'),
                "expected reserved name '{reserved}' to be prefixed with '_', got '{out}'"
            );
        }

        // MIME extension inference (including charset params and +json / svg+xml).
        assert_eq!(
            sanitize_download_filename("metrics", Some("application/json; charset=utf-8")),
            "metrics.json"
        );
        assert_eq!(
            sanitize_download_filename("icon", Some("image/svg+xml")),
            "icon.svg"
        );
        assert_eq!(
            sanitize_download_filename("rawbin", Some("application/octet-stream")),
            "rawbin"
        );

        // Very long names are truncated under filesystem limits while preserving extension.
        let long_name = format!("{}.json", "a".repeat(300));
        let clipped = sanitize_download_filename(&long_name, Some("application/json"));
        assert!(clipped.len() <= MAX_DOWNLOAD_FILENAME_BYTES);
        assert!(clipped.ends_with(".json"));
    }

    #[test]
    fn unique_download_path_avoids_collisions_and_escapes() {
        let dir = tempfile::tempdir().unwrap();
        let p0 = unique_download_path(dir.path(), "report.json");
        assert_eq!(p0, dir.path().join("report.json"));
        std::fs::write(&p0, b"{}").unwrap();

        let p1 = unique_download_path(dir.path(), "report.json");
        assert_eq!(p1, dir.path().join("report (1).json"));
        std::fs::write(&p1, b"{}").unwrap();

        let p2 = unique_download_path(dir.path(), "report.json");
        assert_eq!(p2, dir.path().join("report (2).json"));

        // Extensionless collision handling
        let r0 = unique_download_path(dir.path(), "README");
        assert_eq!(r0, dir.path().join("README"));
        std::fs::write(&r0, b"hi").unwrap();
        let r1 = unique_download_path(dir.path(), "README");
        assert_eq!(r1, dir.path().join("README (1)"));

        // Traversal attempt stays inside `dir`
        let escaped = unique_download_path(dir.path(), "../../evil.txt");
        assert_eq!(escaped.parent(), Some(dir.path()));
        assert_eq!(escaped.file_name().and_then(|n| n.to_str()), Some("evil.txt"));
    }
}
