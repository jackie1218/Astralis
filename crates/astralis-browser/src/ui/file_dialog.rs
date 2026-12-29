//! Cross-platform non-blocking native OS file picker and save dialogs for Astralis.
//!
//! Uses [`rfd::AsyncFileDialog`] parented to the active `winit` window so macOS attaches a
//! non-blocking Cocoa sheet (`beginSheetModalForWindow:`), Windows opens COM STA dialogs
//! parented to the `HWND`, and Linux uses XDG Desktop Portal (`libdbus` / `zenity`) with a
//! graceful `kdialog` and inline manual-path fallback on minimal window managers.

use std::path::PathBuf;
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
            | Self::SaveQrPng => DialogMode::SaveFile,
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

    if let Some(default_name) = req.default_file_name {
        dialog = dialog.set_file_name(default_name);
    }
    if let Some(home) = dirs::home_dir() {
        dialog = dialog.set_directory(home);
    }
    dialog = apply_dialog_filters(dialog, req.kind);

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
    dialog: rfd::AsyncFileDialog,
    kind: FileDialogKind,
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
fn kdialog_filter(kind: FileDialogKind) -> Option<&'static str> {
    match kind {
        FileDialogKind::ImportPasswords => {
            Some("*.csv *.json *.avault *.db *.sqlite|Password Files\n*|All Files")
        }
        FileDialogKind::FirstRunImportFile => {
            Some("*.csv *.html *.htm *.json *.avault|Browser Exports\n*|All Files")
        }
        FileDialogKind::ExportPasswordsCsv => Some("*.csv|Chrome CSV"),
        FileDialogKind::ExportVaultAvault => Some("*.avault|Astralis Encrypted Vault"),
        FileDialogKind::ExportVaultJson => Some("*.json|Astralis Vault JSON"),
        FileDialogKind::ImportBookmarksHtml | FileDialogKind::ExportBookmarksHtml => {
            Some("*.html *.htm|Bookmarks HTML")
        }
        FileDialogKind::LoadExtensionFile => Some("*.zip *.xpi *.crx|Browser Extensions"),
        FileDialogKind::PickWidevineCdm => Some("*.so|Shared Libraries\n*|All Files"),
        FileDialogKind::LoadExtensionFolder => None,
        FileDialogKind::SavePageAs => Some("*.html *.htm|Webpage HTML\n*|All Files"),
        FileDialogKind::SaveImageAs => {
            Some("*.png *.jpg *.jpeg *.webp *.gif *.svg|Images\n*|All Files")
        }
        FileDialogKind::SavePdf => Some("*.pdf|PDF Document"),
        FileDialogKind::SaveQrPng => Some("*.png|PNG Image"),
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
            let start_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
            let mut cmd = std::process::Command::new(&kdialog_bin);
            cmd.arg("--title").arg(&req.title);
            match kind.dialog_mode() {
                DialogMode::PickFile => {
                    cmd.arg("--getopenfilename").arg(&start_dir);
                    if let Some(filter) = kdialog_filter(kind) {
                        cmd.arg(filter);
                    }
                }
                DialogMode::SaveFile => {
                    let initial = match &req.default_file_name {
                        Some(name) => start_dir.join(name),
                        None => start_dir,
                    };
                    cmd.arg("--getsavefilename").arg(&initial);
                    if let Some(filter) = kdialog_filter(kind) {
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

        #[cfg(target_os = "linux")]
        {
            assert!(kdialog_filter(FileDialogKind::SavePageAs).is_some());
            assert!(kdialog_filter(FileDialogKind::SaveImageAs).is_some());
            assert!(kdialog_filter(FileDialogKind::SavePdf).is_some());
            assert!(kdialog_filter(FileDialogKind::SaveQrPng).is_some());
        }
    }
}
