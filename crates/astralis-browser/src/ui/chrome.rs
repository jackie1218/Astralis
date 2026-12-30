//! Themeable `egui 0.38` browser chrome for Astralis.
//!
//! Renders:
//! - Clean Chrome-style tab strip (rounded tabs, subtle borders, `+` new tab, `🛡 INCOGNITO` pill only when active)
//! - Uncluttered navigation toolbar (`←`, `→`, `↻`/`✕`, centered pill Omnibox with inline security/zoom/vault/star controls,
//!   conditional `🧩N` extension chip, and `⋮` Chrome-style overflow menu)
//! - Toggleable Bookmarks Bar (`Ctrl/Cmd+Shift+B`, hidden by default until toggled on)
//! - Inline Find-in-Page bar (`Ctrl/Cmd+F`) with live match counter & highlight stepping
//! - Collapsible right side-drawer with 7 interactive tabs (Bookmarks, History, Passwords,
//!   Extensions, Themes, Security, Media/DRM & System)
//! - Dockable & resizable Chrome DevTools-style Developer Toolset (`F12` / `Ctrl/Cmd+Shift+I`)
//! - Modal dialogs for Bookmark Quick-Edit, Delete Browsing Data (`Ctrl/Cmd+Shift+Delete`),
//!   web `alert()` / `confirm()` / `prompt()`, and permission prompts
//! - Servo WebView FBO blit callback on `LayerId::background()`

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use astralis_extensions::InstalledExtensionSummary;
use astralis_security::{HttpsMode, PermissionDecision, SecurityBadge};
use astralis_theme::ChromeColors;
use astralis_updater::{
    AutoUpdater, UpdateCheckResult, UpdateConfig, UpdateInfo, apply_update,
    current_update_target_path,
};
use astralis_vault::{
    ImportConflictPolicy, ImportOptions, PasswordEntry, PasswordGenOptions, Vault,
};
use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, unbounded};
use dpi::PhysicalSize;
use egui::text::{CCursor, CCursorRange};
use egui::text_edit::TextEditState;
use egui::{
    Align, Align2, Button, Color32, CornerRadius, FontId, Frame, Id, Key, Label, LayerId, Layout,
    Modal, Order, PaintCallback, Panel, Popup, PopupCloseBehavior, PopupKind, RectAlign, RichText,
    ScrollArea, Sense, Shadow, Stroke, StrokeKind, TextEdit, Ui, Vec2, pos2,
};
use egui_glow::CallbackFn;
use euclid::{Point2D, Rect, Scale, Size2D};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use parking_lot::Mutex;
use servo::{
    DeviceIndependentPixel, DevicePixel, DownloadEvent, DownloadId, EmbedderControl,
    EventLoopWaker, InputMethodType, JSValue, LoadStatus, OffscreenRenderingContext, SimpleDialog,
    WebViewId,
};
use url::Url;

use crate::drm::DrmStatus;
use crate::engine::{BrowserEngine, TabMetadata};
use crate::profile::{
    BookmarkEntry, BrowserProfile, ClearBrowsingDataOptions, DEFAULT_BOOKMARK_FOLDER,
    normalize_bookmark_url,
};
use crate::protocols::ReaderDocument;
use crate::ui::autofill::{
    self, AutofillEngineEvent, AutofillFillMode, AutofillFillOutcome, AutofillFormMode,
    AutofillProbeResult, AutofillUiAction, SavePromptMode, TabAutofillState,
};
use crate::ui::context_menu::{
    self, ContextMenuOutcome, ContextMenuPageState, PrintModalAction, PrintModalState,
    QrCodeModalState, QrModalAction, ShareModalAction, ShareModalState,
};
use crate::ui::devtools::{
    DevToolsPanel, FindMatchResult, build_find_clear_script, build_find_in_page_script,
    build_find_step_script, build_page_source_script, build_save_page_script, format_bytes,
    parse_find_result, parse_page_source_result, parse_save_page_result,
};
use crate::ui::file_dialog::{
    FileDialogKind, FileDialogOutcome, FileDialogRequest, FileDialogResult,
    sanitize_download_filename, unique_download_path,
};
use crate::ui::first_run::{FirstRunWizardState, format_password_import_status};
use crate::ui::icons::{self, Icon};
use crate::ui::tls_inspect::{
    self, CertViewerModalState, SecurityPopoverAction, TlsInspectResult,
};

/// Active tab inside the collapsible right side-drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawerTab {
    Bookmarks,
    History,
    Passwords,
    Extensions,
    Themes,
    Security,
    System,
}

/// Window-level actions requested by chrome UI interactions to be executed by the `winit` shell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChromeWindowActions {
    pub toggle_fullscreen: bool,
    pub open_new_window: bool,
    pub focus_webview: bool,
    pub file_dialog: Option<FileDialogRequest>,
}

#[derive(Debug, Clone, Copy, Default)]
struct FileDialogPostEffects {
    refresh_extensions: bool,
    reload_internal_pages: bool,
}

/// State for the Bookmark Quick-Edit popover/modal.
#[derive(Debug, Clone)]
struct BookmarkEditorState {
    id: String,
    title: String,
    url: String,
    folder: String,
    pinned: bool,
    focus_title: bool,
}

/// State for the Delete Browsing Data confirmation modal (`Ctrl/Cmd+Shift+Delete`).
#[derive(Debug, Clone, Copy)]
struct DeleteBrowsingDataModalState {
    clear_history: bool,
    clear_cache: bool,
    clear_cookies: bool,
    close_incognito_tabs: bool,
}

impl Default for DeleteBrowsingDataModalState {
    fn default() -> Self {
        Self {
            clear_history: true,
            clear_cache: true,
            clear_cookies: true,
            close_incognito_tabs: false,
        }
    }
}

/// Asynchronous updater background task message.
enum UpdaterMessage {
    Checked(std::result::Result<UpdateCheckResult, String>),
    Installed(std::result::Result<String, String>),
}

/// Maximum bytes held in RAM for a pending download before automatically spilling to a temp file.
const DOWNLOAD_MEMORY_SPILL_BYTES: usize = 4 * 1024 * 1024;

enum DownloadStorage {
    Memory(Vec<u8>),
    TempFile(tempfile::NamedTempFile),
    DirectFile(fs::File, PathBuf),
    Cancelled,
}

struct PendingDownload {
    suggested_filename: String,
    total_bytes: u64,
    storage: DownloadStorage,
    finished: Option<Result<(), String>>,
}

struct PendingSavePageResult {
    suggested_filename: String,
    content: String,
    is_raw_download: bool,
}

/// Cached browser chrome metadata avoiding per-frame theme rebuilds, encrypted bookmark
/// JSON deserialization, extension manifest cloning, and password vault scans.
struct ChromeMetadataCache {
    // --- Theme Visuals & Colors ---
    applied_visuals_key: Option<(String, bool)>,
    cached_chrome_colors: Option<ChromeColors>,
    theme_dirty: bool,

    // --- Bookmarks ---
    cached_bookmarks: Vec<BookmarkEntry>,
    cached_pinned_bookmarks: Vec<BookmarkEntry>,
    cached_bookmark_folders: Vec<String>,
    cached_bookmark_urls: HashSet<String>,
    bookmarks_dirty: bool,
    cached_starred_url: String,
    cached_is_starred: bool,
    starred_valid: bool,

    // --- Extensions ---
    cached_extensions: Vec<InstalledExtensionSummary>,
    cached_enabled_extension_count: usize,
    extensions_dirty: bool,

    // --- Vault Password Matches ---
    cached_vault_url: String,
    cached_vault_match_count: usize,
    vault_dirty: bool,
}

impl ChromeMetadataCache {
    fn new(profile: &BrowserProfile) -> Self {
        let mut cache = Self {
            applied_visuals_key: None,
            cached_chrome_colors: None,
            theme_dirty: true,
            cached_bookmarks: Vec::new(),
            cached_pinned_bookmarks: Vec::new(),
            cached_bookmark_folders: Vec::new(),
            cached_bookmark_urls: HashSet::new(),
            bookmarks_dirty: true,
            cached_starred_url: String::new(),
            cached_is_starred: false,
            starred_valid: false,
            cached_extensions: Vec::new(),
            cached_enabled_extension_count: 0,
            extensions_dirty: true,
            cached_vault_url: String::new(),
            cached_vault_match_count: 0,
            vault_dirty: true,
        };
        cache.refresh_bookmarks(profile);
        cache.refresh_extensions(profile);
        cache
    }

    /// Synchronizes `egui::Visuals` with the active theme and incognito state only when
    /// the active theme ID, incognito flag, or theme definition actually changed.
    fn sync_theme(
        &mut self,
        ctx: &egui::Context,
        profile: &BrowserProfile,
        is_incognito: bool,
    ) -> ChromeColors {
        let mgr = profile.themes.read();
        let active_id = mgr.active_id();
        let up_to_date = !self.theme_dirty
            && self
                .applied_visuals_key
                .as_ref()
                .is_some_and(|(id, inc)| id == active_id && *inc == is_incognito);
        if up_to_date && let Some(colors) = self.cached_chrome_colors {
            return colors;
        }

        let visuals = mgr.to_egui_visuals(is_incognito);
        let colors = mgr.chrome_colors(is_incognito);
        let active_id_owned = active_id.to_string();
        drop(mgr);

        ctx.set_visuals(visuals);
        self.applied_visuals_key = Some((active_id_owned, is_incognito));
        self.cached_chrome_colors = Some(colors);
        self.theme_dirty = false;
        colors
    }

    fn invalidate_theme(&mut self) {
        self.theme_dirty = true;
    }

    fn refresh_bookmarks(&mut self, profile: &BrowserProfile) {
        let list = profile.list_bookmarks();
        let pinned: Vec<BookmarkEntry> = list.iter().filter(|b| b.pinned).cloned().collect();

        let mut folder_set: BTreeSet<String> = BTreeSet::new();
        folder_set.insert(DEFAULT_BOOKMARK_FOLDER.to_string());
        let mut url_set = HashSet::with_capacity(list.len());
        for entry in &list {
            let folder = entry.folder.trim();
            if !folder.is_empty() {
                folder_set.insert(folder.to_string());
            }
            let norm = normalize_bookmark_url(&entry.url);
            if !norm.is_empty() {
                url_set.insert(norm);
            }
        }
        let mut folders = Vec::with_capacity(folder_set.len());
        if folder_set.remove(DEFAULT_BOOKMARK_FOLDER) {
            folders.push(DEFAULT_BOOKMARK_FOLDER.to_string());
        }
        folders.extend(folder_set);

        self.cached_bookmarks = list;
        self.cached_pinned_bookmarks = pinned;
        self.cached_bookmark_folders = folders;
        self.cached_bookmark_urls = url_set;
        self.bookmarks_dirty = false;
        self.starred_valid = false;
    }

    fn ensure_bookmarks(&mut self, profile: &BrowserProfile) {
        if self.bookmarks_dirty {
            self.refresh_bookmarks(profile);
        }
    }

    fn invalidate_bookmarks(&mut self) {
        self.bookmarks_dirty = true;
        self.starred_valid = false;
    }

    fn is_url_bookmarked(&mut self, profile: &BrowserProfile, url_str: &str) -> bool {
        self.ensure_bookmarks(profile);
        if url_str.is_empty() {
            if !self.starred_valid || !self.cached_starred_url.is_empty() {
                self.cached_starred_url.clear();
                self.cached_is_starred = false;
                self.starred_valid = true;
            }
            return false;
        }
        if !self.starred_valid || self.cached_starred_url != url_str {
            self.cached_starred_url.clear();
            self.cached_starred_url.push_str(url_str);
            let norm = normalize_bookmark_url(url_str);
            self.cached_is_starred = !norm.is_empty() && self.cached_bookmark_urls.contains(&norm);
            self.starred_valid = true;
        }
        self.cached_is_starred
    }

    fn refresh_extensions(&mut self, profile: &BrowserProfile) {
        self.cached_extensions = profile.extensions.list_extensions();
        self.cached_enabled_extension_count =
            self.cached_extensions.iter().filter(|e| e.enabled).count();
        self.extensions_dirty = false;
    }

    fn ensure_extensions(&mut self, profile: &BrowserProfile) {
        if self.extensions_dirty {
            self.refresh_extensions(profile);
        }
    }

    fn invalidate_extensions(&mut self) {
        self.extensions_dirty = true;
    }

    fn enabled_extension_count(&mut self, profile: &BrowserProfile) -> usize {
        self.ensure_extensions(profile);
        self.cached_enabled_extension_count
    }

    fn invalidate_vault(&mut self) {
        self.vault_dirty = true;
    }

    fn vault_match_count(&mut self, profile: &BrowserProfile, active_url: Option<&Url>) -> usize {
        match active_url {
            None => {
                if !self.cached_vault_url.is_empty() || self.vault_dirty {
                    self.cached_vault_url.clear();
                    self.cached_vault_match_count = 0;
                    self.vault_dirty = false;
                }
                0
            }
            Some(url) => {
                let url_str = url.as_str();
                if self.vault_dirty || self.cached_vault_url != url_str {
                    self.cached_vault_url.clear();
                    self.cached_vault_url.push_str(url_str);
                    self.cached_vault_match_count =
                        profile.vault.read().find_passwords_for_url(url).len();
                    self.vault_dirty = false;
                }
                self.cached_vault_match_count
            }
        }
    }
}

/// Interactive browser chrome state owned by the desktop window.
pub struct BrowserChrome {
    pub omnibox_text: String,
    pub omnibox_dirty: bool,
    pub focus_omnibox_requested: bool,
    pub active_drawer: Option<DrawerTab>,
    pub webview_rect: egui::Rect,
    pub last_context_menu_rect: Option<egui::Rect>,
    pub last_autofill_popup_rect: Option<egui::Rect>,
    last_painted_webview_id: Option<WebViewId>,
    last_webview_blit_rect: Arc<Mutex<Option<euclid::default::Rect<i32>>>>,
    cache: ChromeMetadataCache,

    // --- Bookmarks Bar, Quick-Edit, First-Run, Security & Context-Menu Modals ---
    pub bookmarks_bar_visible: bool,
    bookmark_editor: Option<BookmarkEditorState>,
    delete_data_modal: Option<DeleteBrowsingDataModalState>,
    first_run_wizard: Option<FirstRunWizardState>,
    cert_viewer_modal: Option<CertViewerModalState>,
    qr_modal: Option<QrCodeModalState>,
    share_modal: Option<ShareModalState>,
    print_modal: Option<PrintModalState>,
    waker: Option<Box<dyn EventLoopWaker>>,
    file_dialog_busy: bool,

    // --- Active Servo Downloads & Sequential Save Dialog Queue ---
    active_downloads: HashMap<DownloadId, PendingDownload>,
    download_dialog_queue: VecDeque<DownloadId>,
    dialog_download_id: Option<DownloadId>,

    // --- Event-Driven Password Autofill State & Channels ---
    tab_autofill: HashMap<u64, TabAutofillState>,
    autofill_probe_tx: Sender<(u64, String, bool, AutofillProbeResult)>,
    autofill_probe_rx: Receiver<(u64, String, bool, AutofillProbeResult)>,
    autofill_fill_tx: Sender<(u64, String, String, String, bool, AutofillFillOutcome)>,
    autofill_fill_rx: Receiver<(u64, String, String, String, bool, AutofillFillOutcome)>,

    // --- Fallback TLS Inspection Channel ---
    tls_inspect_tx: Sender<TlsInspectResult>,
    tls_inspect_rx: Receiver<TlsInspectResult>,
    tls_inspect_in_flight: HashSet<(String, u16)>,

    // --- Find-in-Page Bar State ---
    pub find_open: bool,
    pub find_focus_requested: bool,
    find_query: String,
    find_last_sent_query: String,
    find_case_sensitive: bool,
    find_result: FindMatchResult,
    find_tx: Sender<FindMatchResult>,
    find_rx: Receiver<FindMatchResult>,

    // --- View Source, Save Page, Reading Mode, Print & Save Image Async Channels ---
    view_source_tx: Sender<(String, String, bool)>,
    view_source_rx: Receiver<(String, String, bool)>,
    save_page_tx: Sender<PendingSavePageResult>,
    save_page_rx: Receiver<PendingSavePageResult>,
    reader_tx: Sender<(ReaderDocument, bool)>,
    reader_rx: Receiver<(ReaderDocument, bool)>,
    print_screenshot_tx: Sender<Result<image::RgbaImage, String>>,
    print_screenshot_rx: Receiver<Result<image::RgbaImage, String>>,
    print_html_tx: Sender<String>,
    print_html_rx: Receiver<String>,
    save_image_tx: Sender<(PathBuf, Result<usize, String>)>,
    save_image_rx: Receiver<(PathBuf, Result<usize, String>)>,

    // --- Pending File-Dialog Save Buffers & Brief Toast Feedback ---
    pending_save_html: Option<String>,
    pending_save_pdf: Option<Vec<u8>>,
    pending_save_qr_png: Option<Vec<u8>>,
    pending_save_image_url: Option<Url>,
    page_action_toast: Option<(String, bool, Instant)>,

    // --- Built-in Chrome DevTools-style Panel ---
    pub devtools: DevToolsPanel,

    // --- Bookmarks Drawer State ---
    bm_search: String,
    bm_selected_folder: String,
    bm_new_title: String,
    bm_new_url: String,
    bm_new_folder: String,
    bm_new_pinned: bool,
    bm_html_path: String,
    show_manual_bm_paths: bool,
    bm_status_msg: Option<String>,

    // --- History Drawer State ---
    hist_search: String,
    hist_status_msg: Option<String>,

    // --- Passwords & Passkeys Drawer State ---
    pw_search: String,
    pw_new_title: String,
    pw_new_url: String,
    pw_new_username: String,
    pw_new_password: String,
    pw_conflict_policy: ImportConflictPolicy,
    pw_export_passphrase: String,
    pw_import_path: String,
    pw_export_path: String,
    show_manual_pw_paths: bool,
    pw_status_msg: Option<String>,
    pw_status_is_warning: bool,
    pw_drawer_cross_origin_confirm_id: Option<String>,

    // --- Extensions Drawer State ---
    ext_load_path: String,
    ext_status_msg: Option<String>,

    // --- Themes Drawer State ---
    theme_status_msg: Option<String>,

    // --- Media, DRM & System Drawer State ---
    graphics_accel: crate::drm::GraphicsAccelStatus,
    cached_drm_status: Option<DrmStatus>,
    drm_cdm_path_input: String,
    drm_status_msg: Option<String>,
    update_status: String,
    available_update: Option<UpdateInfo>,
    updater_busy: bool,
    updater_rx: Option<Receiver<UpdaterMessage>>,
}

impl BrowserChrome {
    pub fn new(initial_url: &Url, profile: &BrowserProfile) -> Self {
        let (tls_inspect_tx, tls_inspect_rx) = unbounded();
        let (find_tx, find_rx) = unbounded();
        let (view_source_tx, view_source_rx) = unbounded();
        let (save_page_tx, save_page_rx) = unbounded();
        let (reader_tx, reader_rx) = unbounded();
        let (print_screenshot_tx, print_screenshot_rx) = unbounded();
        let (print_html_tx, print_html_rx) = unbounded();
        let (save_image_tx, save_image_rx) = unbounded();
        let (autofill_probe_tx, autofill_probe_rx) = unbounded();
        let (autofill_fill_tx, autofill_fill_rx) = unbounded();
        let cache = ChromeMetadataCache::new(profile);
        let bookmarks_bar_visible = profile.bookmarks_bar_visible().unwrap_or(false);
        let drm_cdm_path_input = profile.widevine_cdm_path().unwrap_or_default();

        Self {
            omnibox_text: initial_url.to_string(),
            omnibox_dirty: false,
            focus_omnibox_requested: false,
            active_drawer: None,
            webview_rect: egui::Rect::NOTHING,
            last_context_menu_rect: None,
            last_autofill_popup_rect: None,
            last_painted_webview_id: None,
            last_webview_blit_rect: Arc::new(Mutex::new(None)),
            cache,
            bookmarks_bar_visible,
            bookmark_editor: None,
            delete_data_modal: None,
            first_run_wizard: None,
            cert_viewer_modal: None,
            qr_modal: None,
            share_modal: None,
            print_modal: None,
            waker: None,
            file_dialog_busy: false,
            active_downloads: HashMap::new(),
            download_dialog_queue: VecDeque::new(),
            dialog_download_id: None,
            tab_autofill: HashMap::new(),
            autofill_probe_tx,
            autofill_probe_rx,
            autofill_fill_tx,
            autofill_fill_rx,
            tls_inspect_tx,
            tls_inspect_rx,
            tls_inspect_in_flight: HashSet::new(),
            find_open: false,
            find_focus_requested: false,
            find_query: String::new(),
            find_last_sent_query: String::new(),
            find_case_sensitive: false,
            find_result: FindMatchResult::default(),
            find_tx,
            find_rx,
            view_source_tx,
            view_source_rx,
            save_page_tx,
            save_page_rx,
            reader_tx,
            reader_rx,
            print_screenshot_tx,
            print_screenshot_rx,
            print_html_tx,
            print_html_rx,
            save_image_tx,
            save_image_rx,
            pending_save_html: None,
            pending_save_pdf: None,
            pending_save_qr_png: None,
            pending_save_image_url: None,
            page_action_toast: None,
            devtools: DevToolsPanel::new(),
            bm_search: String::new(),
            bm_selected_folder: String::new(),
            bm_new_title: String::new(),
            bm_new_url: String::new(),
            bm_new_folder: DEFAULT_BOOKMARK_FOLDER.to_string(),
            bm_new_pinned: true,
            bm_html_path: String::new(),
            show_manual_bm_paths: false,
            bm_status_msg: None,
            hist_search: String::new(),
            hist_status_msg: None,
            pw_search: String::new(),
            pw_new_title: String::new(),
            pw_new_url: String::new(),
            pw_new_username: String::new(),
            pw_new_password: String::new(),
            pw_conflict_policy: ImportConflictPolicy::SkipDuplicates,
            pw_export_passphrase: String::new(),
            pw_import_path: String::new(),
            pw_export_path: String::new(),
            show_manual_pw_paths: false,
            pw_status_msg: None,
            pw_status_is_warning: false,
            pw_drawer_cross_origin_confirm_id: None,
            ext_load_path: String::new(),
            ext_status_msg: None,
            theme_status_msg: None,
            cached_drm_status: None,
            graphics_accel: crate::drm::GraphicsAccelStatus::headless(),
            drm_cdm_path_input,
            drm_status_msg: None,
            update_status: format!("Astralis v{} installed.", crate::VERSION),
            available_update: None,
            updater_busy: false,
            updater_rx: None,
        }
    }

    /// Updates the live GPU rendering and hardware video acceleration diagnostics shown in the
    /// System drawer.
    pub fn set_graphics_accel_status(&mut self, status: crate::drm::GraphicsAccelStatus) {
        self.graphics_accel = status;
    }

    /// Installs the `winit` event-loop waker so background browser discovery and import threads
    /// wake the UI immediately upon completion without polling.
    pub fn set_event_loop_waker(&mut self, waker: Box<dyn EventLoopWaker>) {
        self.waker = Some(waker);
    }

    /// Opens the First-Run Setup Wizard (`is_initial_setup = true`) or the standalone
    /// "Import from another browser…" modal (`is_initial_setup = false`).
    pub fn open_first_run_wizard(&mut self, profile: Arc<BrowserProfile>, is_initial_setup: bool) {
        let waker = self.waker.as_ref().map(|w| w.clone_box());
        self.first_run_wizard = Some(FirstRunWizardState::new(profile, is_initial_setup, waker));
    }

    /// Toggles the right side-drawer on `tab` (closes if already showing `tab`).
    pub fn toggle_drawer(&mut self, tab: DrawerTab) {
        if self.active_drawer == Some(tab) {
            self.active_drawer = None;
        } else {
            self.active_drawer = Some(tab);
            self.invalidate_cache_for_drawer(tab);
        }
    }

    fn invalidate_cache_for_drawer(&mut self, tab: DrawerTab) {
        match tab {
            DrawerTab::Bookmarks => self.cache.invalidate_bookmarks(),
            DrawerTab::Passwords => self.cache.invalidate_vault(),
            DrawerTab::Extensions => self.cache.invalidate_extensions(),
            DrawerTab::System => self.cached_drm_status = None,
            _ => {}
        }
    }

    /// Marks the cached bookmarks list dirty (e.g. after incognito data purge).
    pub fn invalidate_bookmarks_cache(&mut self) {
        self.cache.invalidate_bookmarks();
    }

    /// Toggles the horizontal Bookmarks Bar and persists the preference in encrypted settings.
    pub fn toggle_bookmarks_bar(&mut self, profile: &BrowserProfile) {
        self.bookmarks_bar_visible = !self.bookmarks_bar_visible;
        profile.set_bookmarks_bar_visible(self.bookmarks_bar_visible);
    }

    /// Opens the Bookmark Quick-Edit popover for the active tab (creating a new pinned bookmark
    /// first if the active URL is not yet bookmarked).
    pub fn trigger_bookmark_active(&mut self, engine: &Rc<BrowserEngine>) {
        let Some(meta) = engine.active_tab_metadata() else {
            return;
        };
        let Some(ref url) = meta.url else {
            return;
        };
        let url_str = url.as_str().to_string();
        if let Some(existing) = engine.profile.find_bookmark_by_url(&url_str) {
            self.open_bookmark_editor(existing);
        } else if let Ok(created) = engine
            .profile
            .add_bookmark(meta.title.clone(), url_str)
        {
            self.cache.invalidate_bookmarks();
            self.open_bookmark_editor(created);
        }
    }

    fn open_bookmark_editor(&mut self, entry: BookmarkEntry) {
        self.bookmark_editor = Some(BookmarkEditorState {
            id: entry.id,
            title: entry.title,
            url: entry.url,
            folder: entry.folder,
            pinned: entry.pinned,
            focus_title: true,
        });
    }

    /// Opens the compact Delete Browsing Data confirmation modal (`Ctrl/Cmd+Shift+Delete`).
    pub fn open_delete_browsing_data_modal(&mut self) {
        self.delete_data_modal = Some(DeleteBrowsingDataModalState::default());
    }

    /// Opens and focuses the Find-in-Page bar (`Ctrl/Cmd+F`).
    pub fn open_find_bar(&mut self) {
        self.find_open = true;
        self.find_focus_requested = true;
    }

    /// Closes the Find-in-Page bar and clears injected highlights from the active WebView.
    pub fn close_find_bar(&mut self, engine: &Rc<BrowserEngine>) {
        self.find_open = false;
        self.find_result = FindMatchResult::default();
        self.find_last_sent_query.clear();
        if let Some(wv) = engine.active_webview() {
            engine.eval_js_with_ui_notify(&wv, build_find_clear_script(), |_| {});
        }
    }

    /// Captures the active page's HTML source and opens a formatted `astralis://source` tab (`Ctrl/Cmd+U`).
    pub fn request_view_source(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let is_private = wv.is_private();
        let fallback_url = wv
            .url()
            .map(|u| u.as_str().to_string())
            .unwrap_or_else(|| "about:blank".to_string());
        let tx = self.view_source_tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_page_source_script(), move |res| {
            let (url, html) = match res {
                Ok(val) => parse_page_source_result(&val).unwrap_or_else(|| {
                    (fallback_url, "<!-- Unable to read document source -->".to_string())
                }),
                Err(err) => (
                    fallback_url,
                    format!("<!-- Failed to extract page source: {err:?} -->"),
                ),
            };
            let _ = tx.send((url, html, is_private));
        });
    }

    /// Captures the active page (extracting raw JSON/text/CSV payloads when viewing Servo's
    /// built-in JSON/text wrappers, or HTML otherwise) and opens a Save file dialog (`Ctrl/Cmd+S`).
    pub fn request_save_page(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let active_meta = engine.active_tab_metadata();
        let title = active_meta
            .as_ref()
            .map(|m| m.title.clone())
            .unwrap_or_default();
        let url = active_meta
            .as_ref()
            .and_then(|m| m.url.clone())
            .or_else(|| wv.url());
        let fallback_suggested =
            context_menu::suggested_filename_for_page(&title, url.as_ref(), "html");
        let tx = self.save_page_tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_save_page_script(), move |res| {
            let payload = match res {
                Ok(val) => match parse_save_page_result(&val) {
                    Some(snap) => {
                        let ext = if snap.extension.trim().is_empty() {
                            "html"
                        } else {
                            snap.extension.trim()
                        };
                        let raw_suggested =
                            context_menu::suggested_filename_for_page(&title, url.as_ref(), ext);
                        let suggested_filename = if snap.is_raw_download {
                            let mime = (!snap.content_type.is_empty())
                                .then_some(snap.content_type.as_str());
                            sanitize_download_filename(&raw_suggested, mime)
                        } else {
                            raw_suggested
                        };
                        PendingSavePageResult {
                            suggested_filename,
                            content: snap.content,
                            is_raw_download: snap.is_raw_download,
                        }
                    }
                    None => PendingSavePageResult {
                        suggested_filename: fallback_suggested,
                        content: "<!-- Unable to read document source -->".to_string(),
                        is_raw_download: false,
                    },
                },
                Err(err) => PendingSavePageResult {
                    suggested_filename: fallback_suggested,
                    content: format!("<!-- Failed to extract page source: {err:?} -->"),
                    is_raw_download: false,
                },
            };
            let _ = tx.send(payload);
        });
    }

    /// Opens the Print modal (`Ctrl/Cmd+P`) and starts capturing a viewport screenshot and HTML snapshot.
    pub fn open_print_modal(&mut self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let active_meta = engine.active_tab_metadata();
        let title = active_meta
            .as_ref()
            .map(|m| m.title.clone())
            .unwrap_or_else(|| "Untitled Page".to_string());
        let url = active_meta
            .as_ref()
            .and_then(|m| m.url.as_ref())
            .map(|u| u.as_str().to_string())
            .or_else(|| wv.url().map(|u| u.as_str().to_string()));

        self.print_modal = Some(PrintModalState::new(title, url));

        let shot_tx = self.print_screenshot_tx.clone();
        let waker = self.waker.as_ref().map(|w| w.clone_box());
        engine.take_screenshot_with_ui_notify(&wv, move |res| {
            let mapped = res.map_err(|e| format!("Failed to capture viewport preview: {e:?}"));
            let _ = shot_tx.send(mapped);
            if let Some(w) = waker {
                w.wake();
            }
        });

        let html_tx = self.print_html_tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_page_source_script(), move |res| {
            if let Ok(val) = res
                && let Some((_, html)) = parse_page_source_result(&val)
            {
                let _ = html_tx.send(html);
            }
        });
    }

    /// Extracts article content from the active page and opens it in `astralis://reader` (`Alt+Shift+R`).
    pub fn request_reading_mode(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let active_meta = engine.active_tab_metadata();
        let url = active_meta
            .as_ref()
            .and_then(|m| m.url.clone())
            .or_else(|| wv.url());
        if !context_menu::context_menu_capabilities(url.as_ref()).can_reading_mode {
            return;
        }
        let is_private = wv.is_private();
        let fallback_url = url
            .as_ref()
            .map(|u| u.as_str().to_string())
            .unwrap_or_else(|| "about:blank".to_string());
        let fallback_title = active_meta
            .as_ref()
            .map(|m| m.title.clone())
            .unwrap_or_else(|| "Reading Mode".to_string());
        let tx = self.reader_tx.clone();
        engine.eval_js_with_ui_notify(
            &wv,
            context_menu::build_reader_extract_script().to_string(),
            move |res| {
                let json = match res {
                    Ok(JSValue::String(s)) => s,
                    _ => String::new(),
                };
                let doc =
                    context_menu::parse_reader_document(&json, &fallback_url, &fallback_title);
                let _ = tx.send((doc, is_private));
            },
        );
    }

    fn maybe_start_tls_inspect(&mut self, host: &str, port: u16) {
        let normalized = host.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return;
        }
        let key = (normalized.clone(), port);
        if self.tls_inspect_in_flight.insert(key) {
            let waker = self.waker.as_ref().map(|w| w.clone_box());
            tls_inspect::spawn_tls_inspection(
                normalized,
                port,
                self.tls_inspect_tx.clone(),
                waker,
            );
        }
    }

    fn set_page_action_toast(&mut self, msg: String, is_error: bool) {
        self.page_action_toast = Some((msg, is_error, Instant::now() + Duration::from_secs(4)));
    }

    /// Returns the earliest pending autofill delayed SPA hydration or post-submit drain timer,
    /// allowing `app.rs` to schedule `ControlFlow::WaitUntil` with zero idle polling.
    pub fn next_autofill_timer_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        for st in self.tab_autofill.values() {
            for candidate in [st.delayed_probe_at, st.post_submit_probe_at]
                .into_iter()
                .flatten()
            {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(candidate),
                    None => candidate,
                });
            }
        }
        earliest
    }

    /// Returns `true` when an Astralis chrome modal (Bookmark editor, Delete browsing data,
    /// First-Run Setup / Browser Importer, Certificate Viewer, QR Code, Share, or Print) is open.
    pub fn has_modal_open(&self) -> bool {
        self.bookmark_editor.is_some()
            || self.delete_data_modal.is_some()
            || self.first_run_wizard.is_some()
            || self.cert_viewer_modal.is_some()
            || self.qr_modal.is_some()
            || self.share_modal.is_some()
            || self.print_modal.is_some()
    }

    /// Returns `true` when any background chrome channel has unread results ready for repainting.
    pub fn has_pending_async_events(&self) -> bool {
        self.updater_rx.as_ref().is_some_and(|rx| !rx.is_empty())
            || !self.find_rx.is_empty()
            || !self.view_source_rx.is_empty()
            || !self.save_page_rx.is_empty()
            || !self.reader_rx.is_empty()
            || !self.print_screenshot_rx.is_empty()
            || !self.print_html_rx.is_empty()
            || !self.save_image_rx.is_empty()
            || !self.tls_inspect_rx.is_empty()
            || !self.autofill_probe_rx.is_empty()
            || !self.autofill_fill_rx.is_empty()
            || (!self.download_dialog_queue.is_empty()
                && !self.file_dialog_busy
                && self.dialog_download_id.is_none())
            || self
                .next_autofill_timer_deadline()
                .is_some_and(|deadline| Instant::now() >= deadline)
            || self.devtools.has_pending_events()
            || self
                .print_modal
                .as_ref()
                .is_some_and(PrintModalState::has_pending_events)
            || self
                .first_run_wizard
                .as_ref()
                .is_some_and(FirstRunWizardState::has_pending_results)
    }

    /// Returns `true` when overlays, DevTools, Find bar, or background async channels require a full `egui` pass.
    pub fn has_active_overlay_or_async(&self) -> bool {
        self.has_modal_open()
            || self.devtools.open
            || self.find_open
            || self.file_dialog_busy
            || self.updater_busy
            || self.updater_rx.is_some()
            || !self.tls_inspect_in_flight.is_empty()
            || self.page_action_toast.is_some()
            || self.last_autofill_popup_rect.is_some()
            || self.has_pending_async_events()
            || self
                .first_run_wizard
                .as_ref()
                .is_some_and(|w| w.is_busy() || w.has_pending_results())
    }

    /// Processes a completed native OS file/folder dialog result delivered from the `winit` shell.
    pub fn handle_file_dialog_result(&mut self, result: FileDialogResult, engine: &BrowserEngine) {
        let effects = self.apply_file_dialog_result(result, &engine.profile);
        if effects.refresh_extensions {
            engine.refresh_extension_user_contents();
        }
        if effects.reload_internal_pages {
            engine.reload_internal_pages();
        }
    }

    fn apply_file_dialog_result(
        &mut self,
        result: FileDialogResult,
        profile: &BrowserProfile,
    ) -> FileDialogPostEffects {
        self.file_dialog_busy = false;
        let mut effects = FileDialogPostEffects::default();

        match result.kind {
            FileDialogKind::ImportPasswords => match result.outcome {
                FileDialogOutcome::Selected(path) => {
                    let opts = ImportOptions {
                        conflict_policy: self.pw_conflict_policy,
                        ..ImportOptions::default()
                    };
                    let display_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("selected file");
                    match profile.import_passwords_from_file(&path, &opts) {
                        Ok(rep) => {
                            self.cache.invalidate_vault();
                            self.pw_status_is_warning = rep.failed > 0
                                || rep.locked_app_bound > 0
                                || rep.locked_keyring > 0;
                            self.pw_status_msg =
                                Some(format_password_import_status(display_name, &rep));
                            if rep.imported > 0 || rep.updated > 0 {
                                effects.reload_internal_pages = true;
                            }
                        }
                        Err(err) => {
                            self.pw_status_is_warning = true;
                            self.pw_status_msg = Some(format!("Import error: {err}"));
                        }
                    }
                }
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.show_manual_pw_paths = true;
                    self.pw_status_is_warning = true;
                    self.pw_status_msg = Some(msg);
                }
            },
            FileDialogKind::ExportPasswordsCsv => match result.outcome {
                FileDialogOutcome::Selected(path) => match profile.export_passwords_csv_file(&path)
                {
                    Ok(()) => {
                        self.pw_status_is_warning = false;
                        self.pw_status_msg = Some(format!(
                            "Exported Chrome-compatible CSV to '{}'.",
                            path.display()
                        ));
                    }
                    Err(err) => {
                        self.pw_status_is_warning = true;
                        self.pw_status_msg = Some(format!("CSV export error: {err}"));
                    }
                },
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.show_manual_pw_paths = true;
                    self.pw_status_is_warning = true;
                    self.pw_status_msg = Some(msg);
                }
            },
            FileDialogKind::ExportVaultAvault => match result.outcome {
                FileDialogOutcome::Selected(path) => {
                    let custom = self.pw_export_passphrase.trim().to_string();
                    let pass_opt = (!custom.is_empty()).then_some(custom.as_str());
                    match profile.export_vault_file(&path, pass_opt) {
                        Ok(()) => {
                            let mode = if pass_opt.is_some() {
                                "custom passphrase"
                            } else {
                                "profile keyring key"
                            };
                            self.pw_export_passphrase.clear();
                            self.pw_status_is_warning = false;
                            self.pw_status_msg = Some(format!(
                                "Exported encrypted .avault ({mode}) to '{}'.",
                                path.display()
                            ));
                        }
                        Err(err) => {
                            self.pw_status_is_warning = true;
                            self.pw_status_msg = Some(format!(".avault export error: {err}"));
                        }
                    }
                }
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.show_manual_pw_paths = true;
                    self.pw_status_is_warning = true;
                    self.pw_status_msg = Some(msg);
                }
            },
            FileDialogKind::ExportVaultJson => match result.outcome {
                FileDialogOutcome::Selected(path) => match profile.export_vault_json_file(&path) {
                    Ok(()) => {
                        self.pw_status_is_warning = false;
                        self.pw_status_msg =
                            Some(format!("Exported canonical vault JSON to '{}'.", path.display()));
                    }
                    Err(err) => {
                        self.pw_status_is_warning = true;
                        self.pw_status_msg = Some(format!("JSON export error: {err}"));
                    }
                },
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.show_manual_pw_paths = true;
                    self.pw_status_is_warning = true;
                    self.pw_status_msg = Some(msg);
                }
            },
            FileDialogKind::ImportBookmarksHtml => match result.outcome {
                FileDialogOutcome::Selected(path) => {
                    match fs::read_to_string(&path)
                        .map_err(|e| anyhow::anyhow!(e))
                        .and_then(|html| profile.import_bookmarks_html(&html))
                    {
                        Ok(n) => {
                            self.cache.invalidate_bookmarks();
                            self.bm_status_msg = Some(format!(
                                "Imported {n} bookmark(s) from '{}'.",
                                path.display()
                            ));
                            if n > 0 {
                                effects.reload_internal_pages = true;
                            }
                        }
                        Err(err) => {
                            self.bm_status_msg = Some(format!("Bookmarks import failed: {err}"));
                        }
                    }
                }
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.show_manual_bm_paths = true;
                    self.bm_status_msg = Some(msg);
                }
            },
            FileDialogKind::ExportBookmarksHtml => match result.outcome {
                FileDialogOutcome::Selected(path) => {
                    let html = profile.export_bookmarks_html();
                    match fs::write(&path, html) {
                        Ok(()) => {
                            self.bm_status_msg = Some(format!(
                                "Exported bookmarks HTML to '{}'.",
                                path.display()
                            ));
                        }
                        Err(err) => {
                            self.bm_status_msg = Some(format!("Bookmarks export failed: {err}"));
                        }
                    }
                }
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.show_manual_bm_paths = true;
                    self.bm_status_msg = Some(msg);
                }
            },
            FileDialogKind::FirstRunImportFile => {
                if let Some(ref mut wizard) = self.first_run_wizard {
                    let eff = wizard.handle_file_dialog_outcome(result.outcome, profile);
                    if eff.invalidate_bookmarks {
                        self.cache.invalidate_bookmarks();
                    }
                    if eff.invalidate_vault {
                        self.cache.invalidate_vault();
                    }
                    if eff.reload_internal_pages {
                        effects.reload_internal_pages = true;
                    }
                }
            }
            FileDialogKind::LoadExtensionFile | FileDialogKind::LoadExtensionFolder => {
                match result.outcome {
                    FileDialogOutcome::Selected(path) => {
                        match profile.install_extension_from_path(&path) {
                            Ok(ext_id) => {
                                self.cache.invalidate_extensions();
                                self.ext_status_msg =
                                    Some(format!("Installed extension '{ext_id}'."));
                                self.ext_load_path.clear();
                                effects.refresh_extensions = true;
                                effects.reload_internal_pages = true;
                            }
                            Err(err) => {
                                self.ext_status_msg = Some(format!("Install failed: {err}"));
                            }
                        }
                    }
                    FileDialogOutcome::Cancelled => {}
                    FileDialogOutcome::Unavailable(msg) => {
                        self.ext_status_msg = Some(msg);
                    }
                }
            }
            FileDialogKind::PickWidevineCdm => match result.outcome {
                FileDialogOutcome::Selected(path) => {
                    let path_str = path.to_string_lossy().into_owned();
                    self.drm_cdm_path_input = path_str.clone();
                    profile.set_widevine_cdm_path(Some(&path_str));
                    let updated =
                        crate::drm::detect_drm_status(profile.widevine_cdm_path().as_deref());
                    self.drm_status_msg =
                        Some(format!("Widevine status: {}", updated.widevine_badge()));
                    self.cached_drm_status = Some(updated);
                }
                FileDialogOutcome::Cancelled => {}
                FileDialogOutcome::Unavailable(msg) => {
                    self.drm_status_msg = Some(msg);
                }
            },
            FileDialogKind::SavePageAs => {
                let pending = self.pending_save_html.take();
                match result.outcome {
                    FileDialogOutcome::Selected(path) => {
                        if let Some(html) = pending {
                            match fs::write(&path, html) {
                                Ok(()) => {
                                    let msg = format!("Saved page to '{}'.", path.display());
                                    if let Some(ref mut pm) = self.print_modal {
                                        pm.status_message = Some(msg.clone());
                                        pm.is_error = false;
                                    }
                                    self.set_page_action_toast(msg, false);
                                }
                                Err(err) => {
                                    let msg = format!("Failed to save page: {err}");
                                    if let Some(ref mut pm) = self.print_modal {
                                        pm.status_message = Some(msg.clone());
                                        pm.is_error = true;
                                    }
                                    self.set_page_action_toast(msg, true);
                                }
                            }
                        }
                    }
                    FileDialogOutcome::Cancelled => {}
                    FileDialogOutcome::Unavailable(msg) => {
                        self.set_page_action_toast(msg, true);
                    }
                }
            }
            FileDialogKind::SavePdf => {
                let pending = self.pending_save_pdf.take();
                match result.outcome {
                    FileDialogOutcome::Selected(path) => {
                        if let Some(pdf_bytes) = pending {
                            match fs::write(&path, pdf_bytes) {
                                Ok(()) => {
                                    let msg = format!("Saved PDF to '{}'.", path.display());
                                    if let Some(ref mut pm) = self.print_modal {
                                        pm.status_message = Some(msg.clone());
                                        pm.is_error = false;
                                    }
                                    self.set_page_action_toast(msg, false);
                                }
                                Err(err) => {
                                    let msg = format!("Failed to save PDF: {err}");
                                    if let Some(ref mut pm) = self.print_modal {
                                        pm.status_message = Some(msg.clone());
                                        pm.is_error = true;
                                    }
                                    self.set_page_action_toast(msg, true);
                                }
                            }
                        }
                    }
                    FileDialogOutcome::Cancelled => {}
                    FileDialogOutcome::Unavailable(msg) => {
                        if let Some(ref mut pm) = self.print_modal {
                            pm.status_message = Some(msg.clone());
                            pm.is_error = true;
                        }
                        self.set_page_action_toast(msg, true);
                    }
                }
            }
            FileDialogKind::SaveQrPng => {
                let pending = self.pending_save_qr_png.take();
                match result.outcome {
                    FileDialogOutcome::Selected(path) => {
                        if let Some(png_bytes) = pending {
                            match fs::write(&path, png_bytes) {
                                Ok(()) => {
                                    let msg = format!("Saved QR PNG to '{}'.", path.display());
                                    if let Some(ref mut qm) = self.qr_modal {
                                        qm.status_message = Some(msg.clone());
                                    }
                                    self.set_page_action_toast(msg, false);
                                }
                                Err(err) => {
                                    let msg = format!("Failed to save QR PNG: {err}");
                                    if let Some(ref mut qm) = self.qr_modal {
                                        qm.status_message = Some(msg.clone());
                                    }
                                    self.set_page_action_toast(msg, true);
                                }
                            }
                        }
                    }
                    FileDialogOutcome::Cancelled => {}
                    FileDialogOutcome::Unavailable(msg) => {
                        if let Some(ref mut qm) = self.qr_modal {
                            qm.status_message = Some(msg.clone());
                        }
                        self.set_page_action_toast(msg, true);
                    }
                }
            }
            FileDialogKind::SaveImageAs => {
                let pending_url = self.pending_save_image_url.take();
                match result.outcome {
                    FileDialogOutcome::Selected(path) => {
                        if let Some(img_url) = pending_url {
                            if img_url.scheme().eq_ignore_ascii_case("data") {
                                match context_menu::decode_data_url_bytes(&img_url) {
                                    Some(bytes) => match fs::write(&path, &bytes) {
                                        Ok(()) => self.set_page_action_toast(
                                            format!("Saved image to '{}'.", path.display()),
                                            false,
                                        ),
                                        Err(err) => self.set_page_action_toast(
                                            format!("Failed to save image: {err}"),
                                            true,
                                        ),
                                    },
                                    None => self.set_page_action_toast(
                                        "Failed to decode data: image URL.".to_string(),
                                        true,
                                    ),
                                }
                            } else if img_url.scheme().eq_ignore_ascii_case("file") {
                                match img_url
                                    .to_file_path()
                                    .map_err(|()| "Invalid file:// image path".to_string())
                                    .and_then(|src| {
                                        fs::copy(&src, &path)
                                            .map_err(|e| format!("Failed to copy image: {e}"))
                                    }) {
                                    Ok(_) => self.set_page_action_toast(
                                        format!("Saved image to '{}'.", path.display()),
                                        false,
                                    ),
                                    Err(err) => self.set_page_action_toast(err, true),
                                }
                            } else if matches!(img_url.scheme(), "http" | "https") {
                                self.set_page_action_toast(
                                    format!("Downloading image to '{}'…", path.display()),
                                    false,
                                );
                                let waker = self.waker.as_ref().map(|w| w.clone_box());
                                spawn_save_image_download(
                                    img_url,
                                    path,
                                    self.save_image_tx.clone(),
                                    waker,
                                );
                            } else {
                                self.set_page_action_toast(
                                    format!("Unsupported image URL scheme '{}'.", img_url.scheme()),
                                    true,
                                );
                            }
                        }
                    }
                    FileDialogOutcome::Cancelled => {}
                    FileDialogOutcome::Unavailable(msg) => {
                        self.set_page_action_toast(msg, true);
                    }
                }
            }
            FileDialogKind::SaveDownload => {
                if let Some(id) = self.dialog_download_id.take() {
                    match result.outcome {
                        FileDialogOutcome::Selected(dest_path) => {
                            self.finalize_or_stream_download_to_path(id, dest_path);
                        }
                        FileDialogOutcome::Cancelled => {
                            let remove_now = if let Some(pending) = self.active_downloads.get_mut(&id) {
                                pending.storage = DownloadStorage::Cancelled;
                                pending.finished.is_some()
                            } else {
                                false
                            };
                            if remove_now {
                                self.active_downloads.remove(&id);
                            }
                        }
                        FileDialogOutcome::Unavailable(_) => {
                            let suggested = self
                                .active_downloads
                                .get(&id)
                                .map(|p| p.suggested_filename.clone())
                                .unwrap_or_else(|| "download".to_string());
                            let dir = dirs::download_dir()
                                .or_else(dirs::home_dir)
                                .unwrap_or_else(std::env::temp_dir);
                            let _ = fs::create_dir_all(&dir);
                            let dest_path = unique_download_path(&dir, &suggested);
                            self.finalize_or_stream_download_to_path(id, dest_path);
                        }
                    }
                }
            }
        }

        effects
    }

    fn process_download_events(&mut self, engine: &BrowserEngine) {
        for (_wv_id, id, event) in engine.drain_download_events() {
            match event {
                DownloadEvent::Started(info) => {
                    let raw_name = info
                        .suggested_filename
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            info.url
                                .path_segments()
                                .and_then(|mut segs| segs.rfind(|s| !s.is_empty()))
                        })
                        .unwrap_or("download");
                    let sanitized = sanitize_download_filename(raw_name, info.mime_type.as_deref());
                    self.active_downloads.insert(
                        id,
                        PendingDownload {
                            suggested_filename: sanitized.clone(),
                            total_bytes: 0,
                            storage: DownloadStorage::Memory(Vec::new()),
                            finished: None,
                        },
                    );
                    self.download_dialog_queue.push_back(id);
                    self.set_page_action_toast(format!("Preparing download '{sanitized}'…"), false);
                }
                DownloadEvent::Data(bytes) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let mut toast_err: Option<String> = None;
                    if let Some(pending) = self.active_downloads.get_mut(&id) {
                        pending.total_bytes = pending.total_bytes.saturating_add(bytes.len() as u64);
                        let name = pending.suggested_filename.clone();
                        match &mut pending.storage {
                            DownloadStorage::Cancelled => {}
                            DownloadStorage::DirectFile(file, dest_path) => {
                                if let Err(err) = file.write_all(&bytes) {
                                    let msg = format!(
                                        "Failed writing '{}' to '{}': {err}",
                                        name,
                                        dest_path.display()
                                    );
                                    pending.storage = DownloadStorage::Cancelled;
                                    pending.finished = Some(Err(msg.clone()));
                                    toast_err = Some(msg);
                                }
                            }
                            DownloadStorage::TempFile(tmp) => {
                                if let Err(err) = tmp.write_all(&bytes) {
                                    let msg = format!("Failed buffering download '{name}': {err}");
                                    pending.storage = DownloadStorage::Cancelled;
                                    pending.finished = Some(Err(msg.clone()));
                                    toast_err = Some(msg);
                                }
                            }
                            DownloadStorage::Memory(buf) => {
                                if buf.len().saturating_add(bytes.len()) > DOWNLOAD_MEMORY_SPILL_BYTES
                                {
                                    match tempfile::NamedTempFile::new() {
                                        Ok(mut tmp) => {
                                            if let Err(err) = tmp
                                                .write_all(buf)
                                                .and_then(|()| tmp.write_all(&bytes))
                                            {
                                                let msg = format!(
                                                    "Failed spilling download '{name}' to temp file: {err}"
                                                );
                                                pending.storage = DownloadStorage::Cancelled;
                                                pending.finished = Some(Err(msg.clone()));
                                                toast_err = Some(msg);
                                            } else {
                                                pending.storage = DownloadStorage::TempFile(tmp);
                                            }
                                        }
                                        Err(err) => {
                                            let msg = format!(
                                                "Failed creating temp file for '{name}': {err}"
                                            );
                                            pending.storage = DownloadStorage::Cancelled;
                                            pending.finished = Some(Err(msg.clone()));
                                            toast_err = Some(msg);
                                        }
                                    }
                                } else {
                                    buf.extend_from_slice(&bytes);
                                }
                            }
                        }
                    }
                    if let Some(err) = toast_err {
                        self.set_page_action_toast(err, true);
                    }
                }
                DownloadEvent::Finished(result) => {
                    let mut remove_id = false;
                    let mut toast: Option<(String, bool)> = None;
                    if let Some(pending) = self.active_downloads.get_mut(&id) {
                        let name = pending.suggested_filename.clone();
                        match result {
                            Ok(()) => match &mut pending.storage {
                                DownloadStorage::DirectFile(file, dest_path) => {
                                    let flush_res = file.flush();
                                    let dest_display = dest_path.display().to_string();
                                    match flush_res {
                                        Ok(()) => {
                                            toast = Some((
                                                format!(
                                                    "Saved '{}' ({}) to '{}'.",
                                                    name,
                                                    format_bytes(pending.total_bytes),
                                                    dest_display
                                                ),
                                                false,
                                            ));
                                        }
                                        Err(err) => {
                                            toast = Some((
                                                format!("Failed finalizing '{name}': {err}"),
                                                true,
                                            ));
                                        }
                                    }
                                    remove_id = true;
                                }
                                DownloadStorage::Cancelled => {
                                    remove_id = true;
                                }
                                DownloadStorage::Memory(_) | DownloadStorage::TempFile(_) => {
                                    if pending.finished.is_none() {
                                        pending.finished = Some(Ok(()));
                                    }
                                }
                            },
                            Err(reason) => {
                                if !matches!(pending.storage, DownloadStorage::Cancelled) {
                                    toast =
                                        Some((format!("Download '{name}' failed: {reason}"), true));
                                }
                                if let DownloadStorage::DirectFile(_, dest_path) = &pending.storage {
                                    let _ = fs::remove_file(dest_path);
                                }
                                pending.storage = DownloadStorage::Cancelled;
                                pending.finished = Some(Err(reason));
                                if self.dialog_download_id != Some(id) {
                                    remove_id = true;
                                }
                            }
                        }
                    }
                    if remove_id {
                        self.active_downloads.remove(&id);
                    }
                    if let Some((msg, is_err)) = toast {
                        self.set_page_action_toast(msg, is_err);
                    }
                }
            }
        }
    }

    fn enqueue_raw_save_download(&mut self, suggested_filename: String, bytes: Vec<u8>) {
        let id = DownloadId::new();
        let total_bytes = bytes.len() as u64;
        let storage = if bytes.len() > DOWNLOAD_MEMORY_SPILL_BYTES {
            match tempfile::NamedTempFile::new().and_then(|mut tmp| {
                tmp.write_all(&bytes)?;
                Ok(tmp)
            }) {
                Ok(tmp) => DownloadStorage::TempFile(tmp),
                Err(_) => DownloadStorage::Memory(bytes),
            }
        } else {
            DownloadStorage::Memory(bytes)
        };
        self.active_downloads.insert(
            id,
            PendingDownload {
                suggested_filename,
                total_bytes,
                storage,
                finished: Some(Ok(())),
            },
        );
        self.download_dialog_queue.push_back(id);
    }

    fn finalize_or_stream_download_to_path(&mut self, id: DownloadId, dest_path: PathBuf) {
        let Some(mut pending) = self.active_downloads.remove(&id) else {
            return;
        };
        let name = pending.suggested_filename.clone();
        if let Some(Err(reason)) = pending.finished {
            self.set_page_action_toast(format!("Download '{name}' failed: {reason}"), true);
            return;
        }
        let mut dest_file = match fs::File::create(&dest_path) {
            Ok(f) => f,
            Err(err) => {
                self.set_page_action_toast(
                    format!("Failed to save '{}' to '{}': {err}", name, dest_path.display()),
                    true,
                );
                return;
            }
        };
        let stage_res: io::Result<()> = match &mut pending.storage {
            DownloadStorage::Memory(buf) => dest_file.write_all(buf),
            DownloadStorage::TempFile(tmp) => tmp
                .as_file_mut()
                .flush()
                .and_then(|()| tmp.as_file_mut().seek(SeekFrom::Start(0)))
                .and_then(|_| io::copy(tmp.as_file_mut(), &mut dest_file).map(|_| ())),
            DownloadStorage::DirectFile(_, _) | DownloadStorage::Cancelled => Ok(()),
        };
        if let Err(err) = stage_res {
            let _ = fs::remove_file(&dest_path);
            self.set_page_action_toast(
                format!("Failed to write '{}' to '{}': {err}", name, dest_path.display()),
                true,
            );
            return;
        }
        if matches!(pending.finished, Some(Ok(()))) {
            match dest_file.flush() {
                Ok(()) => {
                    self.set_page_action_toast(
                        format!(
                            "Saved '{}' ({}) to '{}'.",
                            name,
                            format_bytes(pending.total_bytes),
                            dest_path.display()
                        ),
                        false,
                    );
                }
                Err(err) => {
                    self.set_page_action_toast(format!("Failed finalizing '{name}': {err}"), true);
                }
            }
        } else {
            self.set_page_action_toast(
                format!("Downloading '{name}' to '{}'…", dest_path.display()),
                false,
            );
            pending.storage = DownloadStorage::DirectFile(dest_file, dest_path);
            self.active_downloads.insert(id, pending);
        }
    }

    fn pop_next_download_dialog(&mut self) -> Option<FileDialogRequest> {
        if self.dialog_download_id.is_some() {
            return None;
        }
        while let Some(id) = self.download_dialog_queue.pop_front() {
            if let Some(pending) = self.active_downloads.get(&id)
                && !matches!(pending.storage, DownloadStorage::Cancelled)
                && !matches!(pending.finished, Some(Err(_)))
            {
                let suggested = pending.suggested_filename.clone();
                self.dialog_download_id = Some(id);
                return Some(FileDialogRequest::save_download(suggested));
            }
            self.active_downloads.remove(&id);
        }
        None
    }

    fn trigger_autofill_probe(
        &self,
        engine: &Rc<BrowserEngine>,
        tab_id: u64,
        drain_submit: bool,
    ) {
        let Some(wv) = engine.webview_by_numeric_id(tab_id) else {
            return;
        };
        let is_private = wv.is_private() || engine.profile.is_incognito;
        let page_url = engine
            .tabs_metadata()
            .into_iter()
            .find(|m| m.id == wv.id())
            .and_then(|m| m.url)
            .or_else(|| wv.url());
        let Some(page_url) = page_url.filter(|u| matches!(u.scheme(), "http" | "https")) else {
            return;
        };
        let effective_drain = drain_submit && !is_private;
        let script = autofill::build_autofill_probe_script(effective_drain);
        let tx = self.autofill_probe_tx.clone();
        let fallback_url = page_url.as_str().to_string();
        engine.eval_js_with_ui_notify(&wv, script, move |res| {
            if let Ok(JSValue::String(raw)) = res
                && let Some(probe) = autofill::parse_probe_result_json(&raw)
            {
                let _ = tx.send((tab_id, fallback_url, is_private, probe));
            }
        });
    }

    fn process_autofill_events(&mut self, engine: &Rc<BrowserEngine>, open_tabs: &[TabMetadata]) {
        let now = Instant::now();
        let open_numeric_ids: HashSet<u64> = open_tabs
            .iter()
            .map(|t| engine.numeric_tab_id(t.id))
            .collect();
        // Immediately drop (and zeroize!) autofill credentials for any closed tabs.
        self.tab_autofill
            .retain(|tab_id, _| open_numeric_ids.contains(tab_id));

        for ev in engine.drain_autofill_events() {
            match ev {
                AutofillEngineEvent::UrlChanged { tab_id, url } => {
                    let prev_had_form = {
                        let st = self.tab_autofill.entry(tab_id).or_default();
                        let had =
                            st.form_mode.is_detected() || st.has_password || st.has_username;
                        if had {
                            st.post_submit_probe_at = Some(now + autofill::POST_SUBMIT_DRAIN_DELAY);
                        }
                        st.on_navigation(&url, now);
                        had
                    };
                    if url.starts_with("http://") || url.starts_with("https://") {
                        self.trigger_autofill_probe(engine, tab_id, prev_had_form);
                    }
                }
                AutofillEngineEvent::LoadComplete { tab_id, url } => {
                    if url.starts_with("http://") || url.starts_with("https://") {
                        let st = self.tab_autofill.entry(tab_id).or_default();
                        st.delayed_probe_at = Some(now + autofill::SPA_HYDRATION_PROBE_DELAY);
                        self.trigger_autofill_probe(engine, tab_id, false);
                    }
                }
                AutofillEngineEvent::InputFocused {
                    tab_id,
                    kind,
                    rect_device_px,
                } => {
                    let st = self.tab_autofill.entry(tab_id).or_default();
                    st.on_input_focused(kind, rect_device_px);
                    self.trigger_autofill_probe(engine, tab_id, false);
                }
                AutofillEngineEvent::InputBlurred { tab_id } => {
                    let should_drain = {
                        let st = self.tab_autofill.entry(tab_id).or_default();
                        let was_login = st.has_password
                            || st.has_username
                            || st.form_mode.is_detected()
                            || st.active_ime_kind == Some(InputMethodType::Password);
                        st.on_input_blurred();
                        if was_login {
                            st.post_submit_probe_at = Some(now + autofill::POST_SUBMIT_DRAIN_DELAY);
                        }
                        was_login
                    };
                    if should_drain {
                        self.trigger_autofill_probe(engine, tab_id, true);
                    }
                }
                AutofillEngineEvent::NavigationSubmitting { tab_id, .. } => {
                    let should_drain = self.tab_autofill.get(&tab_id).is_some_and(|st| {
                        st.form_mode.is_detected()
                            || st.has_password
                            || st.has_username
                            || st.active_ime_kind.is_some()
                    });
                    if should_drain {
                        self.trigger_autofill_probe(engine, tab_id, true);
                    }
                }
            }
        }

        // Fire any due delayed SPA hydration or post-submit drain probes.
        let mut due_probes: Vec<(u64, bool)> = Vec::new();
        for (&tab_id, st) in self.tab_autofill.iter_mut() {
            if let Some(at) = st.delayed_probe_at
                && now >= at
            {
                st.delayed_probe_at = None;
                due_probes.push((tab_id, false));
            }
            if let Some(at) = st.post_submit_probe_at
                && now >= at
            {
                st.post_submit_probe_at = None;
                due_probes.push((tab_id, true));
            }
        }
        for (tab_id, drain_submit) in due_probes {
            self.trigger_autofill_probe(engine, tab_id, drain_submit);
        }

        // Apply completed probe results and classify any submitted credentials.
        while let Ok((tab_id, fallback_url, is_private, probe)) = self.autofill_probe_rx.try_recv()
        {
            if !open_numeric_ids.contains(&tab_id) {
                continue;
            }
            let st = self.tab_autofill.entry(tab_id).or_default();
            st.apply_probe(&probe);
            if let Some(ime) = engine.active_input_method_for_tab(tab_id) {
                st.active_ime_kind = Some(ime.input_method_type);
                st.active_ime_rect_device_px = Some([
                    ime.position.min.x,
                    ime.position.min.y,
                    ime.position.max.x,
                    ime.position.max.y,
                ]);
            }
            if !is_private
                && let Some(ref creds) = probe.pending_submit
            {
                let effective_url_str = if !probe.url.is_empty() {
                    probe.url.as_str()
                } else if !creds.origin.is_empty() {
                    creds.origin.as_str()
                } else {
                    fallback_url.as_str()
                };
                if let Ok(parsed_url) = Url::parse(effective_url_str) {
                    if !creds.password.is_empty() {
                        let origin = astralis_vault::normalize_origin(&parsed_url);
                        let is_save_blocked = engine.profile.is_autofill_save_blocked(&origin);
                        let staged = st.active_staged_username(&parsed_url, now).cloned();
                        let vault = engine.profile.vault.read();
                        if let Some(prompt) = autofill::classify_submitted_credentials(
                            &vault,
                            &parsed_url,
                            creds,
                            staged.as_ref(),
                            is_private,
                            is_save_blocked,
                            now,
                        ) {
                            st.pending_save = Some(prompt);
                        }
                    } else if !creds.username.trim().is_empty() {
                        st.stage_username(
                            &parsed_url,
                            creds.username.clone(),
                            st.last_filled_entry_id.clone(),
                            is_private,
                            now,
                        );
                    }
                }
            }
        }

        // Apply completed autofill execution outcomes with truthful status & toast feedback.
        while let Ok((tab_id, entry_id, username, page_url_str, is_private, outcome)) =
            self.autofill_fill_rx.try_recv()
        {
            let (msg, is_warn) = autofill::format_fill_outcome_message(&outcome, &username);
            self.pw_status_is_warning = is_warn;
            self.pw_status_msg = Some(msg.clone());
            self.set_page_action_toast(msg, is_warn);

            if outcome.ok
                && let Some(st) = self.tab_autofill.get_mut(&tab_id)
            {
                st.popup_dismissed_for_focus = true;
                st.last_filled_entry_id = Some(entry_id.clone());
                if outcome.filled_username
                    && !outcome.filled_password
                    && let Ok(parsed_url) = Url::parse(&page_url_str)
                {
                    st.stage_username(&parsed_url, username, Some(entry_id), is_private, now);
                }
            }
        }
    }

    fn execute_fill_password_entry(
        &mut self,
        engine: &Rc<BrowserEngine>,
        entry: &PasswordEntry,
        mode: AutofillFillMode,
    ) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tab_id = engine.numeric_tab_id(wv.id());
        let is_private = wv.is_private() || engine.profile.is_incognito;
        let page_url_str = engine
            .active_tab_metadata()
            .and_then(|m| m.url)
            .or_else(|| wv.url())
            .map(|u| u.as_str().to_string())
            .unwrap_or_default();
        let entry_id = entry.id.clone();
        let username = entry.username.clone();
        let script = autofill::build_autofill_script(&entry.username, &entry.password, mode);
        let tx = self.autofill_fill_tx.clone();
        engine.eval_js_with_ui_notify(&wv, script, move |res| {
            let outcome = match res {
                Ok(JSValue::String(raw)) => {
                    autofill::parse_fill_outcome_json(&raw).unwrap_or_default()
                }
                _ => AutofillFillOutcome::default(),
            };
            let _ = tx.send((tab_id, entry_id, username, page_url_str, is_private, outcome));
        });
    }

    fn execute_autofill_action(
        &mut self,
        engine: &Rc<BrowserEngine>,
        action: AutofillUiAction,
        active_url: Option<&Url>,
        is_incognito: bool,
    ) {
        let active_tab_num_id = engine.active_tab_numeric_id();
        match action {
            AutofillUiAction::None => {}
            AutofillUiAction::FillEntry { entry_id, mode } => {
                let maybe_entry = engine
                    .profile
                    .vault
                    .read()
                    .passwords()
                    .iter()
                    .find(|e| e.id == entry_id)
                    .cloned();
                if let Some(entry) = maybe_entry {
                    self.execute_fill_password_entry(engine, &entry, mode);
                }
            }
            AutofillUiAction::OpenPasswordsDrawer => {
                self.active_drawer = Some(DrawerTab::Passwords);
                self.cache.invalidate_vault();
            }
            AutofillUiAction::DismissAutofillBar => {
                if let Some(tab_id) = active_tab_num_id {
                    self.tab_autofill
                        .entry(tab_id)
                        .or_default()
                        .dismiss_bar_for_url(active_url);
                }
            }
            AutofillUiAction::DismissFocusedPopup => {
                if let Some(tab_id) = active_tab_num_id
                    && let Some(st) = self.tab_autofill.get_mut(&tab_id)
                {
                    st.popup_dismissed_for_focus = true;
                }
            }
            AutofillUiAction::ConfirmSavePassword => {
                let Some(tab_id) = active_tab_num_id else {
                    return;
                };
                if is_incognito {
                    if let Some(st) = self.tab_autofill.get_mut(&tab_id) {
                        st.dismiss_save_prompt();
                    }
                    return;
                }
                let Some(prompt) = self
                    .tab_autofill
                    .get_mut(&tab_id)
                    .and_then(|st| st.pending_save.take())
                else {
                    return;
                };
                let host_label = prompt.host_display.clone();
                let is_update = match prompt.mode {
                    SavePromptMode::Save => {
                        engine.profile.vault.write().add_password(PasswordEntry {
                            id: String::new(),
                            title: host_label.clone(),
                            origin: prompt.origin.clone(),
                            url: prompt.url.clone(),
                            username: prompt.username.trim().to_string(),
                            password: prompt.password.clone(),
                            totp_secret: None,
                            notes: String::new(),
                            tags: Vec::new(),
                            created_at: String::new(),
                            updated_at: String::new(),
                        });
                        false
                    }
                    SavePromptMode::Update { ref existing_id } => {
                        let mut vault = engine.profile.vault.write();
                        if let Some(mut updated) = vault
                            .passwords()
                            .iter()
                            .find(|e| e.id == *existing_id)
                            .cloned()
                        {
                            updated.username = prompt.username.trim().to_string();
                            updated.password = prompt.password.clone();
                            let _ = vault.update_password(updated);
                            true
                        } else {
                            vault.add_password(PasswordEntry {
                                id: String::new(),
                                title: host_label.clone(),
                                origin: prompt.origin.clone(),
                                url: prompt.url.clone(),
                                username: prompt.username.trim().to_string(),
                                password: prompt.password.clone(),
                                totp_secret: None,
                                notes: String::new(),
                                tags: Vec::new(),
                                created_at: String::new(),
                                updated_at: String::new(),
                            });
                            false
                        }
                    }
                };
                match engine.profile.save_vault() {
                    Ok(()) => {
                        self.cache.invalidate_vault();
                        let verb = if is_update { "Updated" } else { "Saved" };
                        self.set_page_action_toast(
                            format!("{verb} password for '{host_label}'."),
                            false,
                        );
                    }
                    Err(err) => {
                        self.set_page_action_toast(
                            format!("Failed to persist password vault: {err}"),
                            true,
                        );
                    }
                }
            }
            AutofillUiAction::NeverSaveForOrigin(origin) => {
                if !is_incognito {
                    let _ = engine.profile.add_autofill_never_save_origin(&origin);
                }
                if let Some(tab_id) = active_tab_num_id
                    && let Some(st) = self.tab_autofill.get_mut(&tab_id)
                {
                    st.dismiss_save_prompt();
                }
                self.set_page_action_toast(
                    "Astralis won't offer to save passwords for this site.".to_string(),
                    false,
                );
            }
            AutofillUiAction::DismissSavePrompt => {
                if let Some(tab_id) = active_tab_num_id
                    && let Some(st) = self.tab_autofill.get_mut(&tab_id)
                {
                    st.dismiss_save_prompt();
                }
            }
        }
    }

    /// Returns the last painted WebView ID tracked by [`BrowserChrome::render`].
    pub fn last_painted_webview_id(&self) -> Option<WebViewId> {
        self.last_painted_webview_id
    }

    /// Returns the exact physical-pixel WebView blit rect captured on the last full `egui` frame.
    pub fn last_webview_blit_rect(&self) -> Option<euclid::default::Rect<i32>> {
        *self.last_webview_blit_rect.lock()
    }

    /// Synchronizes omnibox text with the active tab's URL unless the user is actively editing it.
    pub fn sync_from_active_tab(&mut self, active: Option<&TabMetadata>) {
        if self.omnibox_dirty {
            return;
        }
        if let Some(meta) = active
            && let Some(ref url) = meta.url
        {
            let s = url.as_str();
            if self.omnibox_text != s {
                self.omnibox_text = s.to_string();
            }
        }
    }

    /// Returns `true` if logical point `(x, y)` lies inside the rendered Servo WebView area.
    pub fn is_in_webview(&self, x: f32, y: f32) -> bool {
        self.webview_rect.contains(egui::pos2(x, y))
    }

    /// Renders all Astralis UI chrome, Bookmarks Bar, Find Bar, Autofill & Save Password Bars,
    /// Side-Drawer, DevTools, dialogs, and queues the Servo FBO blit callback.
    ///
    /// Only invokes `WebView::paint()` when `webview_needs_repaint` is `true` (or the viewport
    /// resized / active tab switched / Servo flagged a repaint), while always blitting the
    /// offscreen FBO so pure `egui` chrome updates never flicker or stall WebRender.
    pub fn render(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        offscreen_ctx: &Rc<OffscreenRenderingContext>,
        webview_needs_repaint: &mut bool,
        is_window_fullscreen: bool,
    ) -> ChromeWindowActions {
        self.poll_updater_channel();
        self.process_download_events(engine);
        while let Ok(res) = self.find_rx.try_recv() {
            self.find_result = res;
        }
        while let Ok((url, html, is_private)) = self.view_source_rx.try_recv() {
            let src_url = engine.store_view_source(url, html);
            self.omnibox_dirty = false;
            engine.create_tab(src_url, is_private);
        }
        let mut pending_save_page_dialog: Option<FileDialogRequest> = None;
        while let Ok(res) = self.save_page_rx.try_recv() {
            if res.is_raw_download {
                self.enqueue_raw_save_download(res.suggested_filename, res.content.into_bytes());
            } else {
                self.pending_save_html = Some(res.content);
                pending_save_page_dialog =
                    Some(FileDialogRequest::save_page_as(res.suggested_filename));
            }
        }
        while let Ok((doc, is_private)) = self.reader_rx.try_recv() {
            let id = engine.store_reader_document(doc);
            let reader_url = Url::parse(&format!("astralis://reader?id={id}"))
                .unwrap_or_else(|_| Url::parse("astralis://reader").expect("valid URL"));
            self.omnibox_dirty = false;
            engine.create_tab(reader_url, is_private);
        }
        while let Ok(shot_res) = self.print_screenshot_rx.try_recv() {
            if let Some(ref mut modal) = self.print_modal {
                match shot_res {
                    Ok(img) => modal.set_screenshot(img),
                    Err(err) => {
                        modal.status_message = Some(err);
                        modal.is_error = true;
                    }
                }
            }
        }
        while let Ok(html) = self.print_html_rx.try_recv() {
            if let Some(ref mut modal) = self.print_modal {
                modal.set_page_html(html);
            }
        }
        while let Ok((path, res)) = self.save_image_rx.try_recv() {
            match res {
                Ok(bytes_len) => {
                    self.set_page_action_toast(
                        format!(
                            "Saved image ({:.1} KiB) to '{}'.",
                            bytes_len as f64 / 1024.0,
                            path.display()
                        ),
                        false,
                    );
                }
                Err(err) => {
                    self.set_page_action_toast(format!("Failed to save image: {err}"), true);
                }
            }
        }
        while let Ok(res) = self.tls_inspect_rx.try_recv() {
            let key = (res.host.to_ascii_lowercase(), res.port);
            self.tls_inspect_in_flight.remove(&key);
            match res.outcome {
                Ok(info) => {
                    engine.set_tab_tls_info(&res.host, res.port, info.clone());
                    if let Some(ref mut modal) = self.cert_viewer_modal
                        && modal.host.eq_ignore_ascii_case(&res.host)
                        && modal.port == res.port
                    {
                        modal.apply_live_info(info);
                    }
                }
                Err(err) => {
                    if let Some(ref mut modal) = self.cert_viewer_modal
                        && modal.host.eq_ignore_ascii_case(&res.host)
                        && modal.port == res.port
                    {
                        modal.apply_inspect_result(Err(err));
                    }
                }
            }
        }

        let is_incognito = engine.is_active_tab_private();
        let colors = self
            .cache
            .sync_theme(ui.ctx(), &engine.profile, is_incognito);

        let tabs = engine.tabs_metadata();
        self.process_autofill_events(engine, &tabs);

        let active_meta = engine.active_tab_metadata();
        let active_url = active_meta.as_ref().and_then(|m| m.url.clone());
        let active_tab_num_id = active_meta.as_ref().map(|m| engine.numeric_tab_id(m.id));
        let is_doc_fullscreen = active_meta.as_ref().is_some_and(|m| m.is_fullscreen);
        self.sync_from_active_tab(active_meta.as_ref());

        // If Certificate Viewer is open and waiting on live TLS metadata, hydrate immediately when cached.
        if let Some(ref mut modal) = self.cert_viewer_modal
            && modal.tls_info.is_none()
            && let Some(info) = engine.cached_tls_info(&modal.host, modal.port)
        {
            modal.apply_live_info(info);
        }

        let mut window_actions = ChromeWindowActions::default();

        // 1. Top Tab Strip + Navigation Toolbar + Bookmarks Bar + Find Bar + Autofill/Save Bars
        //    (hidden during DOM fullscreen).
        if !is_doc_fullscreen {
            self.render_tab_strip(ui, engine, &tabs, active_meta.as_ref(), colors, is_incognito);
            window_actions = self.render_toolbar(
                ui,
                engine,
                active_meta.as_ref(),
                colors,
                is_incognito,
                is_window_fullscreen,
            );
            if self.bookmarks_bar_visible {
                self.render_bookmarks_bar(ui, engine, colors);
            }
            if self.find_open {
                self.render_find_bar(ui, engine, colors);
            }

            // 1a. Save / Update Password Bar (strictly disabled in incognito mode).
            let mut showing_save_bar = false;
            if !is_incognito
                && let Some(tab_num_id) = active_tab_num_id
            {
                let mut save_action = AutofillUiAction::None;
                if let Some(st) = self.tab_autofill.get_mut(&tab_num_id)
                    && let Some(ref mut prompt) = st.pending_save
                {
                    showing_save_bar = true;
                    save_action = autofill::render_save_password_bar(ui, prompt, colors);
                }
                if save_action != AutofillUiAction::None {
                    self.execute_autofill_action(
                        engine,
                        save_action,
                        active_url.as_ref(),
                        is_incognito,
                    );
                }
            }

            // 1b. Compact Top Autofill Bar (when login form detected & matches exist on secure origin).
            if !showing_save_bar
                && let Some(tab_num_id) = active_tab_num_id
                && let Some(ref page_url) = active_url
            {
                let is_insecure_http = autofill::is_insecure_non_loopback_http(page_url);
                let matching_pw_count =
                    self.cache.vault_match_count(&engine.profile, Some(page_url));
                let bar_info = self.tab_autofill.get(&tab_num_id).and_then(|st| {
                    st.should_show_autofill_bar(Some(page_url), matching_pw_count, is_insecure_http)
                        .then(|| (st.form_mode, st.last_filled_entry_id.clone()))
                });
                if let Some((form_mode, prio_id)) = bar_info {
                    let candidates = autofill::candidates_for_url(
                        &engine.profile.vault.read(),
                        page_url,
                        prio_id.as_deref(),
                    );
                    let bar_action =
                        autofill::render_autofill_bar(ui, &candidates, form_mode, colors);
                    if bar_action != AutofillUiAction::None {
                        self.execute_autofill_action(
                            engine,
                            bar_action,
                            Some(page_url),
                            is_incognito,
                        );
                    }
                }
            }
        }

        if window_actions.file_dialog.is_none()
            && !self.file_dialog_busy
            && let Some(req) = pending_save_page_dialog
        {
            window_actions.file_dialog = Some(req);
        }
        if window_actions.file_dialog.is_none()
            && !self.file_dialog_busy
            && let Some(req) = self.pop_next_download_dialog()
        {
            window_actions.file_dialog = Some(req);
        }

        // 2. Collapsible Right Side-Drawer (Bookmarks, History, Vault, Extensions, Themes, Security, System).
        if let Some(drawer_tab) = self.active_drawer {
            self.render_side_drawer(
                ui,
                engine,
                drawer_tab,
                active_meta.as_ref(),
                colors,
                is_incognito,
                &mut window_actions.file_dialog,
            );
        }

        // 3. Dockable Chrome DevTools-style Developer Toolset (Bottom or Right).
        let mut devtools_view_source = false;
        self.devtools.render(
            ui,
            engine,
            active_meta.as_ref(),
            colors,
            &mut devtools_view_source,
        );
        if devtools_view_source {
            self.request_view_source(engine);
        }

        // 4. Remaining viewport rectangle belongs to the active Servo WebView.
        let webview_rect = ui.available_rect_before_wrap();
        self.webview_rect = webview_rect;

        // Resize active Servo WebView if its physical viewport dimensions changed, and only
        // call `active_wv.paint()` when Servo produced a new frame or the viewport / active tab
        // changed. `OffscreenRenderingContext`'s FBO retains the previous frame across pure
        // egui chrome repaints, so the blit callback below always composites cleanly.
        let scale = Scale::<f32, DeviceIndependentPixel, DevicePixel>::new(ui.ctx().pixels_per_point());
        let phys_w = (webview_rect.width() * scale.get()).round().max(1.0) as u32;
        let phys_h = (webview_rect.height() * scale.get()).round().max(1.0) as u32;
        if engine.take_needs_repaint() {
            *webview_needs_repaint = true;
        }
        if let Some(active_wv) = engine.active_webview() {
            let current = active_wv.size();
            if (current.width as u32) != phys_w || (current.height as u32) != phys_h {
                active_wv.resize(PhysicalSize::new(phys_w, phys_h));
                *webview_needs_repaint = true;
            }
            if self.last_painted_webview_id != Some(active_wv.id()) {
                self.last_painted_webview_id = Some(active_wv.id());
                *webview_needs_repaint = true;
            }
            if *webview_needs_repaint {
                active_wv.paint();
                *webview_needs_repaint = false;
            }
        } else {
            self.last_painted_webview_id = None;
            *webview_needs_repaint = false;
        }

        // Blit Servo's offscreen FBO into the egui background layer at `webview_rect`.
        if webview_rect.width() >= 1.0
            && webview_rect.height() >= 1.0
            && let Some(render_to_parent) = offscreen_ctx.render_to_parent_callback()
        {
            let blit_rect_slot = Arc::clone(&self.last_webview_blit_rect);
            ui.ctx().layer_painter(LayerId::background()).add(PaintCallback {
                rect: webview_rect,
                callback: Arc::new(CallbackFn::new(move |info, painter| {
                    let clip = info.viewport_in_pixels();
                    let rect_in_parent = Rect::new(
                        Point2D::new(clip.left_px, clip.from_bottom_px),
                        Size2D::new(clip.width_px, clip.height_px),
                    );
                    *blit_rect_slot.lock() = Some(rect_in_parent);
                    render_to_parent(painter.gl(), rect_in_parent);
                })),
            });
        } else {
            *self.last_webview_blit_rect.lock() = None;
        }

        // 5. Status bar link-hover tooltip & brief page-action toast.
        if let Some(status_text) = active_meta
            .as_ref()
            .and_then(|m| m.status_text.as_deref())
            .filter(|s| !s.is_empty())
        {
            egui::Tooltip::always_open(
                ui.ctx().clone(),
                LayerId::new(Order::Tooltip, Id::unique("astralis_status_tooltip")),
                Id::unique("astralis_status_layer"),
                webview_rect.left_bottom() + Vec2::new(6.0, -24.0),
            )
            .show(|ui| {
                ui.add(Label::new(truncate_text(status_text, 96)).extend());
            });
        }
        if let Some((ref msg, is_err, until)) = self.page_action_toast {
            if Instant::now() < until {
                let toast_color = if is_err {
                    colors.warning
                } else {
                    colors.success
                };
                egui::Area::new(Id::unique("astralis_page_action_toast"))
                    .order(Order::Tooltip)
                    .fixed_pos(webview_rect.left_bottom() + Vec2::new(10.0, -38.0))
                    .interactable(false)
                    .show(ui.ctx(), |ui| {
                        Frame::NONE
                            .fill(colors.panel_bg)
                            .stroke(Stroke::new(1.0, toast_color))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    icons::inline_icon(
                                        ui,
                                        if is_err { Icon::Warning } else { Icon::Check },
                                        13.0,
                                        toast_color,
                                    );
                                    ui.label(
                                        RichText::new(truncate_text(msg, 90))
                                            .small()
                                            .color(colors.text_primary),
                                    );
                                });
                            });
                    });
            } else {
                self.page_action_toast = None;
            }
        }

        // 6. Chrome-style Right-Click Context Menu overlay.
        self.last_context_menu_rect = None;
        if engine.has_active_context_menu() {
            let ppp = ui.ctx().pixels_per_point().max(0.1);
            let dpp = engine
                .active_webview()
                .map(|wv| wv.device_pixels_per_css_pixel().get().max(0.01))
                .unwrap_or(ppp);
            let page_state = ContextMenuPageState {
                url: active_meta.as_ref().and_then(|m| m.url.clone()),
                title: active_meta
                    .as_ref()
                    .map(|m| m.title.clone())
                    .unwrap_or_default(),
                is_private: is_incognito,
                can_go_back: active_meta.as_ref().is_some_and(|m| m.can_go_back),
                can_go_forward: active_meta.as_ref().is_some_and(|m| m.can_go_forward),
            };
            let render_res = engine.with_active_context_menu(|_, menu| {
                let pos = menu.position();
                let anchor_pos = pos2(
                    webview_rect.min.x + pos.min.x as f32 / ppp,
                    webview_rect.min.y + pos.min.y as f32 / ppp,
                );
                let inspect_css_point = (pos.min.x as f32 / dpp, pos.min.y as f32 / dpp);
                context_menu::render_context_menu(
                    ui.ctx(),
                    menu,
                    anchor_pos,
                    inspect_css_point,
                    &page_state,
                    colors,
                )
            });
            if let Some((outcome, menu_rect)) = render_res {
                self.last_context_menu_rect = Some(menu_rect);
                self.dispatch_context_menu_outcome(
                    ui.ctx(),
                    engine,
                    outcome,
                    &mut window_actions,
                );
            }
        }

        // 6b. Focused-Input Floating Autofill Suggestion Popup overlay.
        self.last_autofill_popup_rect = None;
        if !engine.has_active_context_menu()
            && !self.has_modal_open()
            && !ui.ctx().any_popup_open()
            && webview_rect.width() >= 1.0
            && webview_rect.height() >= 1.0
            && let Some(tab_num_id) = active_tab_num_id
            && let Some(ref page_url) = active_url
        {
            let matching_pw_count = self.cache.vault_match_count(&engine.profile, Some(page_url));
            let live_ime = engine.active_input_method_for_tab(tab_num_id);
            let popup_info = self.tab_autofill.get(&tab_num_id).and_then(|st| {
                st.should_show_focused_popup(matching_pw_count).then(|| {
                    let anchor_dev = live_ime
                        .map(|ime| {
                            [
                                ime.position.min.x,
                                ime.position.min.y,
                                ime.position.max.x,
                                ime.position.max.y,
                            ]
                        })
                        .or(st.active_ime_rect_device_px);
                    (
                        anchor_dev,
                        st.focused_rect_css,
                        st.focused_kind,
                        st.last_filled_entry_id.clone(),
                    )
                })
            });
            if let Some((anchor_dev, anchor_css, focused_kind, prio_id)) = popup_info {
                let is_insecure_http = autofill::is_insecure_non_loopback_http(page_url);
                let candidates = autofill::candidates_for_url(
                    &engine.profile.vault.read(),
                    page_url,
                    prio_id.as_deref(),
                );
                let (popup_action, popup_rect) = autofill::render_focused_input_popup(
                    ui.ctx(),
                    webview_rect,
                    anchor_dev,
                    anchor_css,
                    focused_kind,
                    &candidates,
                    is_insecure_http,
                    colors,
                );
                self.last_autofill_popup_rect = popup_rect;
                if popup_action != AutofillUiAction::None {
                    self.execute_autofill_action(engine, popup_action, Some(page_url), is_incognito);
                }
            }
        }

        // 7. Chrome & web content modals (First-Run/Importer, Certificate Viewer, QR/Share/Print,
        //    Bookmark editor, delete browsing data, alert/confirm/prompt, permissions).
        if let Some(mut wizard) = self.first_run_wizard.take() {
            let outcome = wizard.render(ui.ctx(), engine, colors, self.file_dialog_busy);
            if outcome.invalidate_bookmarks {
                self.cache.invalidate_bookmarks();
            }
            if outcome.invalidate_vault {
                self.cache.invalidate_vault();
            }
            if outcome.invalidate_theme {
                self.cache.invalidate_theme();
            }
            if outcome.reload_internal_pages {
                engine.reload_internal_pages();
            }
            if window_actions.file_dialog.is_none() && outcome.file_dialog.is_some() {
                window_actions.file_dialog = outcome.file_dialog;
            }
            if outcome.keep_open {
                self.first_run_wizard = Some(wizard);
            }
        }
        if let Some(mut cert_modal) = self.cert_viewer_modal.take()
            && cert_modal.show(ui.ctx(), colors)
        {
            self.cert_viewer_modal = Some(cert_modal);
        }
        if let Some(mut qr_modal) = self.qr_modal.take() {
            match qr_modal.show(ui.ctx(), colors) {
                QrModalAction::None => {
                    self.qr_modal = Some(qr_modal);
                }
                QrModalAction::Close => {}
                QrModalAction::SavePng {
                    suggested_filename,
                    png_bytes,
                } => {
                    if !self.file_dialog_busy && window_actions.file_dialog.is_none() {
                        self.pending_save_qr_png = Some(png_bytes);
                        window_actions.file_dialog =
                            Some(FileDialogRequest::save_qr_png(suggested_filename));
                    }
                    self.qr_modal = Some(qr_modal);
                }
            }
        }
        if let Some(mut share_modal) = self.share_modal.take() {
            match share_modal.show(ui.ctx(), colors) {
                ShareModalAction::None => {
                    self.share_modal = Some(share_modal);
                }
                ShareModalAction::Close => {}
                ShareModalAction::OpenQrCode(url) => {
                    self.qr_modal = Some(QrCodeModalState::new(url));
                }
            }
        }
        if let Some(mut print_modal) = self.print_modal.take() {
            match print_modal.show(ui.ctx(), colors) {
                PrintModalAction::None => {
                    self.print_modal = Some(print_modal);
                }
                PrintModalAction::Close => {}
                PrintModalAction::SavePdf {
                    suggested_filename,
                    pdf_bytes,
                } => {
                    if !self.file_dialog_busy && window_actions.file_dialog.is_none() {
                        self.pending_save_pdf = Some(pdf_bytes);
                        window_actions.file_dialog =
                            Some(FileDialogRequest::save_pdf(suggested_filename));
                    }
                    self.print_modal = Some(print_modal);
                }
                PrintModalAction::SavePrintableHtml {
                    suggested_filename,
                    html,
                } => {
                    if !self.file_dialog_busy && window_actions.file_dialog.is_none() {
                        self.pending_save_html = Some(html);
                        window_actions.file_dialog =
                            Some(FileDialogRequest::save_page_as(suggested_filename));
                    }
                    self.print_modal = Some(print_modal);
                }
            }
        }
        self.render_bookmark_editor_modal(ui.ctx(), engine);
        self.render_delete_browsing_data_modal(ui.ctx(), engine, colors);
        self.render_active_dialogs(ui.ctx(), engine);
        self.render_permission_prompts(ui.ctx(), engine);

        if window_actions.file_dialog.is_some() {
            self.file_dialog_busy = true;
        }

        window_actions
    }

    fn dispatch_context_menu_outcome(
        &mut self,
        ctx: &egui::Context,
        engine: &Rc<BrowserEngine>,
        outcome: ContextMenuOutcome,
        window_actions: &mut ChromeWindowActions,
    ) {
        match outcome {
            ContextMenuOutcome::None => {}
            ContextMenuOutcome::Dismiss => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
            }
            ContextMenuOutcome::ServoAction(action) => {
                engine.select_active_context_menu_action(action);
                self.last_context_menu_rect = None;
            }
            ContextMenuOutcome::Back => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                if let Some(wv) = engine.active_webview() {
                    self.omnibox_dirty = false;
                    wv.go_back(1);
                }
            }
            ContextMenuOutcome::Forward => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                if let Some(wv) = engine.active_webview() {
                    self.omnibox_dirty = false;
                    wv.go_forward(1);
                }
            }
            ContextMenuOutcome::Reload => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                if let Some(wv) = engine.active_webview() {
                    self.omnibox_dirty = false;
                    wv.reload();
                }
            }
            ContextMenuOutcome::OpenUrlInNewTab { url, private } => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.omnibox_dirty = false;
                engine.create_tab(url, private);
            }
            ContextMenuOutcome::CopyText(text) => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                ctx.copy_text(text);
            }
            ContextMenuOutcome::SaveImageAs(url) => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                if !self.file_dialog_busy && window_actions.file_dialog.is_none() {
                    let suggested = context_menu::suggested_filename_for_image(&url);
                    self.pending_save_image_url = Some(url);
                    window_actions.file_dialog = Some(FileDialogRequest::save_image_as(suggested));
                }
            }
            ContextMenuOutcome::SavePageAs => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.request_save_page(engine);
            }
            ContextMenuOutcome::PrintPage => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.open_print_modal(engine);
            }
            ContextMenuOutcome::OpenReadingMode => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.request_reading_mode(engine);
            }
            ContextMenuOutcome::OpenQrModal(url) => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.qr_modal = Some(QrCodeModalState::new(url));
            }
            ContextMenuOutcome::TranslateToEnglish(url) => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                if let Some(translate_url) = context_menu::build_google_translate_url(&url) {
                    self.omnibox_dirty = false;
                    engine.create_tab(translate_url, engine.is_active_tab_private());
                }
            }
            ContextMenuOutcome::OpenShareModal { title, url } => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.share_modal = Some(ShareModalState::new(title, url));
            }
            ContextMenuOutcome::ViewPageSource => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.request_view_source(engine);
            }
            ContextMenuOutcome::InspectAtPoint { css_x, css_y } => {
                engine.dismiss_active_context_menu();
                self.last_context_menu_rect = None;
                self.devtools.inspect_at_point(engine, css_x, css_y);
            }
        }
    }

    fn render_tab_strip(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        tabs: &[TabMetadata],
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        is_incognito: bool,
    ) {
        let active_id = active_meta.map(|m| m.id);
        let frame = Frame::default()
            .fill(colors.tab_bar_bg)
            .inner_margin(egui::Margin::symmetric(8, 4));
        let spinner_angle = (ui.ctx().input(|i| i.time) as f32) * 5.0;

        Panel::top("astralis_tabs").frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if is_incognito {
                    Frame::NONE
                        .fill(colors.incognito_accent.gamma_multiply(0.18))
                        .stroke(Stroke::new(0.75, colors.incognito_accent))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                icons::inline_icon(ui, Icon::Shield, 11.0, colors.incognito_accent);
                                ui.label(
                                    RichText::new("INCOGNITO")
                                        .strong()
                                        .size(10.5)
                                        .color(colors.incognito_accent),
                                );
                            });
                        });
                }

                ScrollArea::horizontal()
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            for tab in tabs {
                                let is_active = Some(tab.id) == active_id;
                                let bg = if is_active {
                                    colors.tab_active_bg
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let stroke = if is_active {
                                    Stroke::new(
                                        1.0,
                                        if tab.is_private {
                                            colors.incognito_accent
                                        } else {
                                            colors.border
                                        },
                                    )
                                } else if tab.is_private {
                                    Stroke::new(0.75, colors.incognito_accent.gamma_multiply(0.45))
                                } else {
                                    Stroke::NONE
                                };

                                Frame::NONE
                                    .fill(bg)
                                    .stroke(stroke)
                                    .corner_radius(CornerRadius::same(8))
                                    .inner_margin(egui::Margin::symmetric(9, 4))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            if tab.is_private {
                                                icons::inline_icon(
                                                    ui,
                                                    Icon::Shield,
                                                    11.5,
                                                    colors.incognito_accent,
                                                );
                                            } else if matches!(
                                                tab.load_status,
                                                LoadStatus::Started | LoadStatus::HeadParsed
                                            ) {
                                                let (spin_rect, _) = ui.allocate_exact_size(
                                                    Vec2::splat(12.0),
                                                    Sense::hover(),
                                                );
                                                icons::paint_spinner_icon(
                                                    ui.painter(),
                                                    spin_rect.center(),
                                                    12.0,
                                                    spinner_angle,
                                                    colors.accent,
                                                );
                                                ui.ctx().request_repaint_after(
                                                    Duration::from_millis(16),
                                                );
                                            }
                                            let title_color = if is_active {
                                                colors.text_primary
                                            } else {
                                                colors.text_secondary
                                            };
                                            let label = RichText::new(truncate_text(&tab.title, 22))
                                                .size(12.5)
                                                .color(title_color);
                                            let tab_btn = ui.add(
                                                Button::selectable(is_active, label).frame(false),
                                            );
                                            if tab_btn.clicked() && !is_active {
                                                self.omnibox_dirty = false;
                                                engine.activate_tab(tab.id);
                                            }
                                            if tab_btn.middle_clicked() {
                                                engine.close_tab(tab.id);
                                                if engine.profile.is_incognito {
                                                    self.cache.invalidate_bookmarks();
                                                }
                                            }
                                            tab_btn.context_menu(|ui| {
                                                if ui.button("Duplicate Tab").clicked() {
                                                    self.omnibox_dirty = false;
                                                    engine.duplicate_tab(tab.id);
                                                    ui.close();
                                                }
                                                if ui.button("Reload Tab").clicked() {
                                                    if let Some(wv) = engine.webview_by_id(tab.id) {
                                                        wv.reload();
                                                    }
                                                    ui.close();
                                                }
                                                if ui
                                                    .button("View Page Source (Ctrl/Cmd+U)")
                                                    .clicked()
                                                {
                                                    if !is_active {
                                                        engine.activate_tab(tab.id);
                                                    }
                                                    self.request_view_source(engine);
                                                    ui.close();
                                                }
                                                if ui.button("Bookmark Tab (Ctrl/Cmd+D)").clicked()
                                                {
                                                    if let Some(ref url) = tab.url {
                                                        let url_str = url.as_str().to_string();
                                                        if let Some(existing) = engine
                                                            .profile
                                                            .find_bookmark_by_url(&url_str)
                                                        {
                                                            self.open_bookmark_editor(existing);
                                                        } else if let Ok(created) = engine
                                                            .profile
                                                            .add_bookmark(tab.title.clone(), url_str)
                                                        {
                                                            self.cache.invalidate_bookmarks();
                                                            self.open_bookmark_editor(created);
                                                        }
                                                    }
                                                    ui.close();
                                                }
                                                let can_reopen = engine.closed_tabs_count() > 0;
                                                if ui
                                                    .add_enabled(
                                                        can_reopen,
                                                        Button::new(
                                                            "Reopen Closed Tab (Ctrl/Cmd+Shift+T)",
                                                        ),
                                                    )
                                                    .clicked()
                                                {
                                                    self.omnibox_dirty = false;
                                                    engine.reopen_closed_tab();
                                                    ui.close();
                                                }
                                                ui.separator();
                                                if ui.button("Close Tab").clicked() {
                                                    engine.close_tab(tab.id);
                                                    if engine.profile.is_incognito {
                                                        self.cache.invalidate_bookmarks();
                                                    }
                                                    ui.close();
                                                }
                                            });
                                            let close = icons::icon_button(
                                                ui,
                                                Icon::Close,
                                                9.5,
                                                Vec2::splat(18.0),
                                                colors.text_muted,
                                                colors.tab_hover_bg,
                                                true,
                                            );
                                            if close.clicked() {
                                                engine.close_tab(tab.id);
                                                if engine.profile.is_incognito {
                                                    self.cache.invalidate_bookmarks();
                                                }
                                            }
                                        });
                                    });
                            }

                            if icons::icon_button_with_tooltip(
                                ui,
                                Icon::Plus,
                                13.0,
                                Vec2::splat(24.0),
                                colors.text_primary,
                                colors.tab_hover_bg,
                                true,
                                "New Tab (Ctrl/Cmd+T)",
                            )
                            .clicked()
                            {
                                self.omnibox_dirty = false;
                                let url = Url::parse("astralis://newtab").expect("valid URL");
                                engine.create_tab(url, engine.profile.is_incognito);
                                self.focus_omnibox_requested = true;
                            }
                        });
                    });
            });
        });
    }

    fn render_toolbar(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        is_incognito: bool,
        is_window_fullscreen: bool,
    ) -> ChromeWindowActions {
        let mut window_actions = ChromeWindowActions::default();
        let frame = Frame::default()
            .fill(colors.toolbar_bg)
            .inner_margin(egui::Margin::symmetric(8, 5));

        Panel::top("astralis_toolbar").frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let can_back = active_meta.is_some_and(|m| m.can_go_back);
                let can_fwd = active_meta.is_some_and(|m| m.can_go_forward);
                let loading = active_meta.is_some_and(|m| {
                    matches!(m.load_status, LoadStatus::Started | LoadStatus::HeadParsed)
                });

                // Left: crisp vector circular-hover navigation buttons (Back, Forward, Stop/Reload).
                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::Back,
                    15.0,
                    Vec2::splat(28.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    can_back,
                    "Back",
                )
                .clicked()
                    && let Some(wv) = engine.active_webview()
                {
                    self.omnibox_dirty = false;
                    wv.go_back(1);
                }

                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::Forward,
                    15.0,
                    Vec2::splat(28.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    can_fwd,
                    "Forward",
                )
                .clicked()
                    && let Some(wv) = engine.active_webview()
                {
                    self.omnibox_dirty = false;
                    wv.go_forward(1);
                }

                if loading {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Stop,
                        13.0,
                        Vec2::splat(28.0),
                        colors.text_primary,
                        colors.tab_hover_bg,
                        true,
                        "Stop loading",
                    )
                    .clicked()
                        && let Some(wv) = engine.active_webview()
                    {
                        wv.stop();
                    }
                } else if icons::icon_button_with_tooltip(
                    ui,
                    Icon::Reload,
                    14.5,
                    Vec2::splat(28.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    true,
                    "Reload (Ctrl/Cmd+R)",
                )
                .clicked()
                    && let Some(wv) = engine.active_webview()
                {
                    self.omnibox_dirty = false;
                    wv.reload();
                }

                let tab_blocked = active_meta.map(|m| m.blocked_count).unwrap_or(0);
                let zoom = active_meta.map(|m| m.page_zoom).unwrap_or(1.0);
                let matching_pw_count = self
                    .cache
                    .vault_match_count(&engine.profile, active_meta.and_then(|m| m.url.as_ref()));
                let ext_count = self.cache.enabled_extension_count(&engine.profile);

                // Right of Omnibox (Extensions chip only when enabled or active, plus MoreVert overflow menu)
                // and flexible centered pill Omnibox filling remaining horizontal space.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;

                    // Overflow Menu Button (anchored BOTTOM_END to Chrome-style popup).
                    let overflow_popup_id = Id::unique("astralis_overflow_menu_popup");
                    let menu_open = Popup::is_id_open(ui.ctx(), overflow_popup_id);
                    let menu_btn = ui
                        .add(
                            Button::new("")
                                .selected(menu_open)
                                .frame_when_inactive(menu_open)
                                .corner_radius(CornerRadius::same(14))
                                .min_size(Vec2::splat(28.0)),
                        )
                        .on_hover_text("Customize and control Astralis");
                    let dot_color = if menu_open || self.available_update.is_some() {
                        colors.accent
                    } else {
                        colors.text_primary
                    };
                    icons::paint_icon(
                        ui.painter(),
                        menu_btn.rect.center(),
                        15.0,
                        Icon::MoreVert,
                        dot_color,
                    );

                    window_actions = self.render_overflow_menu(
                        &menu_btn,
                        overflow_popup_id,
                        engine,
                        colors,
                        is_incognito,
                        is_window_fullscreen,
                        zoom,
                        tab_blocked,
                        ext_count,
                    );

                    // Subtle Extensions button ONLY when enabled extensions > 0 or Extensions drawer is open.
                    let ext_active = self.active_drawer == Some(DrawerTab::Extensions);
                    if ext_count > 0 || ext_active {
                        let ext_clicked = if ext_count > 0 {
                            let label = ext_count.to_string();
                            let fill = if ext_active {
                                colors.accent.gamma_multiply(0.20)
                            } else {
                                Color32::TRANSPARENT
                            };
                            let icon_col = if ext_active {
                                colors.accent
                            } else {
                                colors.text_primary
                            };
                            icons::icon_text_button(
                                ui,
                                Icon::Extensions,
                                14.0,
                                &label,
                                icon_col,
                                icon_col,
                                fill,
                                colors.tab_hover_bg,
                                14,
                            )
                            .on_hover_text("Extensions (Ctrl/Cmd+Shift+E)")
                            .clicked()
                        } else {
                            icons::icon_selectable_button(
                                ui,
                                ext_active,
                                Icon::Extensions,
                                14.5,
                                Vec2::splat(28.0),
                                if ext_active {
                                    colors.accent
                                } else {
                                    colors.text_primary
                                },
                                colors.accent.gamma_multiply(0.20),
                                colors.tab_hover_bg,
                            )
                            .on_hover_text("Extensions (Ctrl/Cmd+Shift+E)")
                            .clicked()
                        };
                        if ext_clicked {
                            self.toggle_drawer(DrawerTab::Extensions);
                        }
                    }

                    // Single Pill Omnibox containing left security badge (+ Security Popover),
                    // optional blocked-count Shields chip, frameless TextEdit, and right inline
                    // controls (Zoom%, Passwords match chip, Star).
                    let omnibox_id = Id::unique("astralis_omnibox_input");
                    let omnibox_focused = ui.ctx().memory(|m| m.has_focus(omnibox_id));
                    let omnibox_stroke = if omnibox_focused {
                        Stroke::new(1.5, colors.input_focus_border)
                    } else {
                        Stroke::new(1.0, colors.input_border)
                    };

                    let pill_width = ui.available_width().max(120.0);
                    Frame::NONE
                        .fill(colors.input_bg)
                        .stroke(omnibox_stroke)
                        .corner_radius(CornerRadius::same(16))
                        .inner_margin(egui::Margin::symmetric(8, 2))
                        .show(ui, |ui| {
                            ui.set_width((pill_width - 16.0).max(100.0));
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;

                                // Left inside pill: security icon toggling Chrome-style Security Popover.
                                let (badge_icon, badge_color, badge_tip) =
                                    match active_meta.map(|m| &m.security_badge) {
                                        Some(SecurityBadge::SecureHttps) => (
                                            Icon::Lock,
                                            colors.success,
                                            "Connection is secure — view site security & certificate",
                                        ),
                                        Some(SecurityBadge::LocalSecure) => (
                                            Icon::Lock,
                                            colors.success,
                                            "Local secure context — view site security",
                                        ),
                                        Some(SecurityBadge::Internal) => {
                                            (Icon::Sparkle, colors.accent, "Astralis internal page")
                                        }
                                        Some(SecurityBadge::MixedContent) => (
                                            Icon::Warning,
                                            colors.warning,
                                            "HTTPS page with mixed content — view details",
                                        ),
                                        Some(SecurityBadge::InsecureHttp) => (
                                            Icon::LockOpen,
                                            colors.warning,
                                            "Unencrypted HTTP connection — view security details",
                                        ),
                                        Some(SecurityBadge::Dangerous(reason)) => {
                                            (Icon::Danger, colors.danger, reason.as_str())
                                        }
                                        None => (Icon::Sparkle, colors.text_muted, "No active page"),
                                    };
                                let sec_popup_id = Id::unique("astralis_security_popover");
                                let sec_open = Popup::is_id_open(ui.ctx(), sec_popup_id);
                                let sec_btn = icons::icon_selectable_button(
                                    ui,
                                    sec_open,
                                    badge_icon,
                                    13.5,
                                    Vec2::new(24.0, 22.0),
                                    badge_color,
                                    colors.tab_hover_bg,
                                    colors.tab_hover_bg,
                                )
                                .on_hover_text(badge_tip);

                                let active_url = active_meta.and_then(|m| m.url.as_ref());
                                let active_tls = active_meta.and_then(|m| m.tls_info.as_ref());
                                let (sec_action, popover_open) =
                                    tls_inspect::render_security_popover(
                                        &sec_btn,
                                        sec_popup_id,
                                        active_url,
                                        active_meta.map(|m| &m.security_badge),
                                        active_tls,
                                        tab_blocked,
                                        colors,
                                    );
                                if popover_open
                                    && active_tls.is_none()
                                    && let Some(u) = active_url
                                    && u.scheme().eq_ignore_ascii_case("https")
                                    && let Some(host) = u.host_str()
                                {
                                    let port = u.port_or_known_default().unwrap_or(443);
                                    if engine.cached_tls_info(host, port).is_none() {
                                        self.maybe_start_tls_inspect(host, port);
                                    }
                                }
                                match sec_action {
                                    SecurityPopoverAction::None => {}
                                    SecurityPopoverAction::OpenCertificateDetails => {
                                        if let Some(u) = active_url
                                            && let Some(host) = u.host_str()
                                        {
                                            let port = u.port_or_known_default().unwrap_or(443);
                                            let cached = active_tls
                                                .cloned()
                                                .or_else(|| engine.cached_tls_info(host, port));
                                            if cached.is_none() {
                                                self.maybe_start_tls_inspect(host, port);
                                            }
                                            self.cert_viewer_modal =
                                                Some(CertViewerModalState::new(
                                                    host.to_string(),
                                                    port,
                                                    u.as_str().to_string(),
                                                    cached,
                                                ));
                                        }
                                    }
                                    SecurityPopoverAction::OpenShieldsDrawer => {
                                        self.active_drawer = Some(DrawerTab::Security);
                                    }
                                }

                                // Separate tiny Shields chip ONLY when `tab_blocked > 0`.
                                if tab_blocked > 0 {
                                    let blocked_label = tab_blocked.to_string();
                                    if compact_icon_count_chip(
                                        ui,
                                        Icon::Shield,
                                        &blocked_label,
                                        colors.accent,
                                        colors.tab_hover_bg,
                                    )
                                    .on_hover_text(format!(
                                        "{tab_blocked} tracker/ad request(s) blocked — open Shields & Security"
                                    ))
                                    .clicked()
                                    {
                                        self.toggle_drawer(DrawerTab::Security);
                                    }
                                }

                                // Right inside pill: Star, optional Vault match chip, optional Zoom%, and center TextEdit.
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;

                                    // Star bookmark button (`Ctrl/Cmd+D`).
                                    let active_url_str = active_meta
                                        .and_then(|m| m.url.as_ref())
                                        .map(|u| u.as_str())
                                        .unwrap_or("");
                                    let is_starred =
                                        self.cache.is_url_bookmarked(&engine.profile, active_url_str);
                                    let (star_icon, star_col, star_tip) = if is_starred {
                                        (
                                            Icon::StarFilled,
                                            colors.accent,
                                            "Edit bookmark (Ctrl/Cmd+D)",
                                        )
                                    } else {
                                        (
                                            Icon::StarOutline,
                                            colors.text_muted,
                                            "Bookmark this page (Ctrl/Cmd+D)",
                                        )
                                    };
                                    if icons::icon_button_with_tooltip(
                                        ui,
                                        star_icon,
                                        14.0,
                                        Vec2::splat(22.0),
                                        star_col,
                                        colors.tab_hover_bg,
                                        true,
                                        star_tip,
                                    )
                                    .clicked()
                                    {
                                        self.trigger_bookmark_active(engine);
                                    }

                                    // Omnibox Key Chip + Popover (shown when matching passwords exist or Save prompt active).
                                    let active_tab_num_id =
                                        active_meta.map(|m| engine.numeric_tab_id(m.id));
                                    let (af_form_mode, af_has_pending_save, af_prio_id) =
                                        active_tab_num_id
                                            .and_then(|tid| self.tab_autofill.get(&tid))
                                            .map(|st| {
                                                (
                                                    st.form_mode,
                                                    !is_incognito && st.pending_save.is_some(),
                                                    st.last_filled_entry_id.clone(),
                                                )
                                            })
                                            .unwrap_or((AutofillFormMode::None, false, None));
                                    if matching_pw_count > 0 || af_has_pending_save {
                                        let pw_popup_id = Id::unique("astralis_autofill_popover");
                                        let pw_popup_open = Popup::is_id_open(ui.ctx(), pw_popup_id);
                                        let pw_label = if matching_pw_count > 0 {
                                            matching_pw_count.to_string()
                                        } else {
                                            "Save".to_string()
                                        };
                                        let pw_hover = if pw_popup_open
                                            || af_form_mode.is_detected()
                                            || af_has_pending_save
                                        {
                                            colors.accent.gamma_multiply(0.18)
                                        } else {
                                            colors.tab_hover_bg
                                        };
                                        let pw_btn = compact_icon_count_chip(
                                            ui,
                                            Icon::Key,
                                            &pw_label,
                                            colors.accent,
                                            pw_hover,
                                        )
                                        .on_hover_text(
                                            "Saved passwords & autofill for this site (Ctrl/Cmd+Shift+P)",
                                        );
                                        if (af_form_mode.is_detected()
                                            || af_has_pending_save
                                            || pw_popup_open)
                                            && !pw_btn.hovered()
                                        {
                                            ui.painter().rect_stroke(
                                                pw_btn.rect,
                                                CornerRadius::same(10),
                                                Stroke::new(
                                                    0.85,
                                                    colors.accent.gamma_multiply(0.55),
                                                ),
                                                StrokeKind::Inside,
                                            );
                                        }
                                        let candidates = if (pw_popup_open || pw_btn.clicked())
                                            && matching_pw_count > 0
                                            && let Some(u) = active_url
                                        {
                                            autofill::candidates_for_url(
                                                &engine.profile.vault.read(),
                                                u,
                                                af_prio_id.as_deref(),
                                            )
                                        } else {
                                            Vec::new()
                                        };
                                        let is_insecure_http = active_url
                                            .is_some_and(autofill::is_insecure_non_loopback_http);
                                        let (pw_action, _) = autofill::render_autofill_popover(
                                            &pw_btn,
                                            pw_popup_id,
                                            active_url,
                                            &candidates,
                                            af_form_mode,
                                            is_insecure_http,
                                            af_has_pending_save,
                                            colors,
                                        );
                                        if pw_action != AutofillUiAction::None {
                                            self.execute_autofill_action(
                                                engine,
                                                pw_action,
                                                active_url,
                                                is_incognito,
                                            );
                                        }
                                    }

                                    // Zoom pill ONLY when `|zoom - 1.0| > 0.01`.
                                    if (zoom - 1.0).abs() > 0.01
                                        && ui
                                            .add(
                                                Button::new(
                                                    RichText::new(format!(
                                                        "{}%",
                                                        (zoom * 100.0).round() as i32
                                                    ))
                                                    .size(11.0)
                                                    .color(colors.text_secondary),
                                                )
                                                .fill(colors.panel_bg)
                                                .stroke(Stroke::new(0.75, colors.border))
                                                .corner_radius(CornerRadius::same(10))
                                                .min_size(Vec2::new(36.0, 20.0)),
                                            )
                                            .on_hover_text("Reset zoom to 100% (Ctrl/Cmd+0)")
                                            .clicked()
                                    {
                                        engine.set_active_zoom(1.0);
                                    }

                                    // Center inside pill: frameless single-line Omnibox TextEdit.
                                    let hint = if is_incognito {
                                        "Search privately or enter web address"
                                    } else {
                                        "Search or enter web address"
                                    };
                                    let edit_w = ui.available_width().max(48.0);
                                    let resp = ui.add_sized(
                                        Vec2::new(edit_w, 22.0),
                                        TextEdit::singleline(&mut self.omnibox_text)
                                            .id(omnibox_id)
                                            .frame(Frame::NONE)
                                            .hint_text(hint),
                                    );

                                    if self.focus_omnibox_requested {
                                        self.focus_omnibox_requested = false;
                                        resp.request_focus();
                                    }
                                    if resp.changed() {
                                        self.omnibox_dirty = true;
                                    }
                                    if resp.gained_focus()
                                        && let Some(mut state) =
                                            TextEditState::load(ui.ctx(), omnibox_id)
                                    {
                                        state.cursor.set_char_range(Some(CCursorRange::two(
                                            CCursor::new(0),
                                            CCursor::new(self.omnibox_text.chars().count()),
                                        )));
                                        state.store(ui.ctx(), omnibox_id);
                                    }
                                    if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                        self.omnibox_dirty = false;
                                        if let Some(url) = crate::resolve_omnibox_input(
                                            &self.omnibox_text,
                                            crate::DEFAULT_SEARCH_TEMPLATE,
                                        ) {
                                            engine.navigate_active(url);
                                        }
                                        window_actions.focus_webview = true;
                                    }
                                });
                            });
                        });
                });
            });
        });

        window_actions
    }

    #[allow(clippy::too_many_arguments)]
    fn render_overflow_menu(
        &mut self,
        menu_btn: &egui::Response,
        popup_id: Id,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
        is_incognito: bool,
        is_window_fullscreen: bool,
        zoom: f32,
        tab_blocked: u64,
        ext_count: usize,
    ) -> ChromeWindowActions {
        let mut actions = ChromeWindowActions::default();
        let mut close_popup = false;

        let menu_frame = Frame::NONE
            .fill(colors.panel_bg)
            .stroke(Stroke::new(1.0, colors.border))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(egui::Margin::same(10))
            .shadow(Shadow {
                offset: [0, 4],
                blur: 14,
                spread: 0,
                color: Color32::from_black_alpha(90),
            });

        Popup::from_toggle_button_response(menu_btn)
            .id(popup_id)
            .kind(PopupKind::Menu)
            .align(RectAlign::BOTTOM_END)
            .gap(6.0)
            .width(324.0)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
            .frame(menu_frame)
            .show(|ui| {
                ui.set_width(304.0);
                ui.spacing_mut().item_spacing.y = 8.0;

                // Optional slim accent banner ONLY when a newer Astralis release is available.
                if let Some(ref update) = self.available_update {
                    let banner_text = format!("Update available: {}", update.tag_name);
                    let (banner_rect, banner_resp) =
                        ui.allocate_exact_size(Vec2::new(304.0, 34.0), Sense::click());
                    let bg = if banner_resp.hovered() {
                        colors.accent
                    } else {
                        colors.accent.lerp_to_gamma(colors.panel_bg, 0.25)
                    };
                    ui.painter().rect(
                        banner_rect,
                        CornerRadius::same(10),
                        bg,
                        Stroke::new(1.0, colors.accent),
                        StrokeKind::Inside,
                    );
                    icons::paint_icon(
                        ui.painter(),
                        pos2(banner_rect.min.x + 18.0, banner_rect.center().y),
                        14.0,
                        Icon::Update,
                        Color32::WHITE,
                    );
                    ui.painter().text(
                        pos2(banner_rect.min.x + 34.0, banner_rect.center().y),
                        Align2::LEFT_CENTER,
                        banner_text,
                        FontId::proportional(12.5),
                        Color32::WHITE,
                    );
                    if banner_resp.clicked() {
                        self.active_drawer = Some(DrawerTab::System);
                        self.invalidate_cache_for_drawer(DrawerTab::System);
                        close_popup = true;
                    }
                }

                // Top 3 Quick-Action Pill Cards (`New tab`, `New window`, `Incognito`).
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let card_w = (304.0 - 16.0) / 3.0;
                    if overflow_quick_action_card(
                        ui,
                        card_w,
                        QuickActionIcon::NewTab,
                        "New tab",
                        colors,
                    )
                    .on_hover_text(platform_shortcut("T", false))
                    .clicked()
                    {
                        self.omnibox_dirty = false;
                        let url = Url::parse("astralis://newtab").expect("valid URL");
                        engine.create_tab(url, engine.profile.is_incognito);
                        self.focus_omnibox_requested = true;
                        close_popup = true;
                    }
                    if overflow_quick_action_card(
                        ui,
                        card_w,
                        QuickActionIcon::NewWindow,
                        "New window",
                        colors,
                    )
                    .clicked()
                    {
                        actions.open_new_window = true;
                        close_popup = true;
                    }
                    if overflow_quick_action_card(
                        ui,
                        card_w,
                        QuickActionIcon::Incognito,
                        "Incognito",
                        colors,
                    )
                    .on_hover_text(platform_shortcut("N", true))
                    .clicked()
                    {
                        self.omnibox_dirty = false;
                        let url = Url::parse("astralis://incognito").expect("valid URL");
                        engine.create_tab(url, true);
                        self.focus_omnibox_requested = true;
                        close_popup = true;
                    }
                });

                // Section: Your Astralis
                ui.label(
                    RichText::new("Your Astralis")
                        .size(13.0)
                        .color(colors.text_secondary),
                );
                overflow_section_frame(colors, egui::Margin::same(6)).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;

                    // Profile header row: circular monogram + profile name + Encrypted/Incognito pill + chevron
                    let (row_rect, row_resp) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width().max(260.0), 38.0),
                        Sense::click(),
                    );
                    if row_resp.hovered() {
                        ui.painter().rect_filled(
                            row_rect,
                            CornerRadius::same(8),
                            colors.tab_hover_bg,
                        );
                    }
                    let avatar_center = pos2(row_rect.min.x + 20.0, row_rect.center().y);
                    let avatar_col = if is_incognito {
                        colors.incognito_accent
                    } else {
                        colors.accent
                    };
                    paint_profile_avatar(
                        ui.painter(),
                        avatar_center,
                        &engine.profile.profile_name,
                        avatar_col,
                    );
                    ui.painter().text(
                        pos2(row_rect.min.x + 42.0, row_rect.center().y),
                        Align2::LEFT_CENTER,
                        truncate_text(&engine.profile.profile_name, 16),
                        FontId::proportional(13.5),
                        colors.text_primary,
                    );
                    let pill_label = if is_incognito {
                        "Incognito"
                    } else {
                        "Encrypted"
                    };
                    let pill_w = 72.0;
                    let pill_rect = egui::Rect::from_center_size(
                        pos2(row_rect.max.x - 22.0 - pill_w * 0.5, row_rect.center().y),
                        Vec2::new(pill_w, 22.0),
                    );
                    ui.painter().rect_filled(
                        pill_rect,
                        CornerRadius::same(11),
                        avatar_col.lerp_to_gamma(colors.panel_bg, 0.25),
                    );
                    ui.painter().text(
                        pill_rect.center(),
                        Align2::CENTER_CENTER,
                        pill_label,
                        FontId::proportional(11.5),
                        Color32::WHITE,
                    );
                    icons::paint_icon(
                        ui.painter(),
                        pos2(row_rect.max.x - 10.0, row_rect.center().y),
                        11.0,
                        Icon::ChevronRight,
                        colors.text_muted,
                    );
                    if row_resp.clicked() {
                        self.omnibox_dirty = false;
                        let url = Url::parse("astralis://about").expect("valid URL");
                        engine.navigate_active(url);
                        close_popup = true;
                    }

                    ui.separator();

                    if overflow_menu_row(
                        ui,
                        Icon::Key,
                        "Passwords and autofill",
                        "",
                        true,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Passwords);
                        close_popup = true;
                    }
                    let hist_sc = platform_shortcut("H", false);
                    if overflow_menu_row(ui, Icon::History, "History", &hist_sc, false, false, colors)
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::History);
                        close_popup = true;
                    }
                    let bm_sc = platform_shortcut("O", true);
                    if overflow_menu_row(
                        ui,
                        Icon::StarOutline,
                        "Bookmarks and lists",
                        &bm_sc,
                        false,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Bookmarks);
                        close_popup = true;
                    }
                    let bm_bar_sc = platform_shortcut("B", true);
                    let bm_bar_icon = if self.bookmarks_bar_visible {
                        Icon::CheckboxChecked
                    } else {
                        Icon::CheckboxUnchecked
                    };
                    if overflow_menu_row(
                        ui,
                        bm_bar_icon,
                        "Show bookmarks bar",
                        &bm_bar_sc,
                        false,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_bookmarks_bar(&engine.profile);
                    }
                    let ext_hint = if ext_count > 0 {
                        ext_count.to_string()
                    } else {
                        String::new()
                    };
                    if overflow_menu_row(
                        ui,
                        Icon::Extensions,
                        "Extensions",
                        &ext_hint,
                        true,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Extensions);
                        close_popup = true;
                    }
                    if overflow_menu_row(
                        ui,
                        Icon::Import,
                        "Import from another browser…",
                        "",
                        true,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.open_first_run_wizard(Arc::clone(&engine.profile), false);
                        close_popup = true;
                    }
                    #[cfg(target_os = "macos")]
                    let del_sc = "Cmd+Shift+Del";
                    #[cfg(not(target_os = "macos"))]
                    let del_sc = "Ctrl+Shift+Del";
                    if overflow_menu_row(
                        ui,
                        Icon::Close,
                        "Delete browsing data",
                        del_sc,
                        false,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.open_delete_browsing_data_modal();
                        close_popup = true;
                    }
                });

                // Section: Tools and actions
                ui.label(
                    RichText::new("Tools and actions")
                        .size(13.0)
                        .color(colors.text_secondary),
                );

                // Zoom + Fullscreen Card
                overflow_section_frame(colors, egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        icons::inline_icon(ui, Icon::Search, 14.0, colors.text_secondary);
                        ui.label(RichText::new("Zoom").color(colors.text_primary));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;

                            let fs_tip = if is_window_fullscreen {
                                "Exit fullscreen (F11)"
                            } else {
                                "Fullscreen (F11)"
                            };
                            let fs_icon = if is_window_fullscreen {
                                Icon::FullscreenExit
                            } else {
                                Icon::FullscreenEnter
                            };
                            if icons::icon_button_with_tooltip(
                                ui,
                                fs_icon,
                                13.5,
                                Vec2::splat(26.0),
                                if is_window_fullscreen {
                                    colors.accent
                                } else {
                                    colors.text_primary
                                },
                                colors.tab_hover_bg,
                                true,
                                fs_tip,
                            )
                            .clicked()
                            {
                                actions.toggle_fullscreen = true;
                                close_popup = true;
                            }

                            ui.separator();

                            if icons::icon_button_with_tooltip(
                                ui,
                                Icon::Plus,
                                12.5,
                                Vec2::splat(26.0),
                                colors.text_primary,
                                colors.tab_hover_bg,
                                true,
                                "Zoom in",
                            )
                            .clicked()
                            {
                                engine.set_active_zoom(zoom + 0.1);
                            }

                            let pct = (zoom * 100.0).round() as i32;
                            if ui
                                .add(
                                    Button::new(
                                        RichText::new(format!("{pct}%"))
                                            .size(12.5)
                                            .color(colors.text_primary),
                                    )
                                    .frame_when_inactive(false)
                                    .corner_radius(CornerRadius::same(8))
                                    .min_size(Vec2::new(42.0, 24.0)),
                                )
                                .on_hover_text("Reset zoom to 100%")
                                .clicked()
                            {
                                engine.set_active_zoom(1.0);
                            }

                            if icons::icon_button_with_tooltip(
                                ui,
                                Icon::Minus,
                                12.5,
                                Vec2::splat(26.0),
                                colors.text_primary,
                                colors.tab_hover_bg,
                                true,
                                "Zoom out",
                            )
                            .clicked()
                            {
                                engine.set_active_zoom(zoom - 0.1);
                            }
                        });
                    });
                });

                // Tools Card
                overflow_section_frame(colors, egui::Margin::same(6)).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;

                    let find_sc = platform_shortcut("F", false);
                    if overflow_menu_row(
                        ui,
                        Icon::Search,
                        "Find in page",
                        &find_sc,
                        false,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.open_find_bar();
                        close_popup = true;
                    }
                    let src_sc = platform_shortcut("U", false);
                    if overflow_menu_row(
                        ui,
                        Icon::PageSource,
                        "View page source",
                        &src_sc,
                        false,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.request_view_source(engine);
                        close_popup = true;
                    }
                    if overflow_menu_row(
                        ui,
                        Icon::DevTools,
                        "Developer tools",
                        "F12",
                        false,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.devtools.toggle();
                        close_popup = true;
                    }
                    let sec_hint = if tab_blocked > 0 {
                        format!("{tab_blocked} blocked")
                    } else {
                        String::new()
                    };
                    if overflow_menu_row(
                        ui,
                        Icon::Shield,
                        "Shields & security",
                        &sec_hint,
                        true,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Security);
                        close_popup = true;
                    }
                    if overflow_menu_row(
                        ui,
                        Icon::Palette,
                        "Themes & appearance",
                        "",
                        true,
                        false,
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Themes);
                        close_popup = true;
                    }
                    if overflow_menu_row(
                        ui,
                        Icon::Settings,
                        "Media, DRM & updates",
                        "",
                        true,
                        self.available_update.is_some(),
                        colors,
                    )
                    .clicked()
                    {
                        self.toggle_drawer(DrawerTab::System);
                        close_popup = true;
                    }
                });

                // Footer Row (`Exit` | `Settings` on left, `About` on right).
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if icons::icon_text_button(
                        ui,
                        Icon::Exit,
                        13.5,
                        "Exit",
                        colors.text_primary,
                        colors.text_secondary,
                        Color32::TRANSPARENT,
                        colors.tab_hover_bg,
                        8,
                    )
                    .clicked()
                    {
                        engine.request_exit();
                        close_popup = true;
                    }
                    if icons::icon_text_button(
                        ui,
                        Icon::Settings,
                        13.5,
                        "Settings",
                        colors.text_primary,
                        colors.text_secondary,
                        Color32::TRANSPARENT,
                        colors.tab_hover_bg,
                        8,
                    )
                    .clicked()
                    {
                        self.omnibox_dirty = false;
                        let url = Url::parse("astralis://settings").expect("valid URL");
                        engine.navigate_active(url);
                        close_popup = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (about_rect, about_resp) =
                            ui.allocate_exact_size(Vec2::new(66.0, 26.0), Sense::click());
                        if about_resp.hovered() {
                            ui.painter().rect_filled(
                                about_rect,
                                CornerRadius::same(8),
                                colors.tab_hover_bg,
                            );
                        }
                        ui.painter().text(
                            pos2(about_rect.min.x + 8.0, about_rect.center().y),
                            Align2::LEFT_CENTER,
                            "About",
                            FontId::proportional(13.0),
                            colors.text_secondary,
                        );
                        icons::paint_icon(
                            ui.painter(),
                            pos2(about_rect.max.x - 10.0, about_rect.center().y),
                            11.0,
                            Icon::ChevronRight,
                            colors.text_muted,
                        );
                        if about_resp.clicked() {
                            self.omnibox_dirty = false;
                            let url = Url::parse("astralis://about").expect("valid URL");
                            engine.navigate_active(url);
                            close_popup = true;
                        }
                    });
                });
            });

        if close_popup {
            Popup::close_id(&menu_btn.ctx, popup_id);
        }

        actions
    }

    fn render_bookmarks_bar(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
    ) {
        self.cache.ensure_bookmarks(&engine.profile);

        let frame = Frame::default()
            .fill(colors.toolbar_bg)
            .stroke(Stroke::new(0.5, colors.border))
            .inner_margin(egui::Margin::symmetric(8, 3));

        let mut open_editor_for: Option<BookmarkEntry> = None;
        let mut unpin_id: Option<String> = None;
        let mut delete_id: Option<String> = None;
        let mut trigger_bookmark = false;

        Panel::top("astralis_bookmarks_bar")
            .frame(frame)
            .show(ui, |ui| {
                let pinned = &self.cache.cached_pinned_bookmarks;

                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if pinned.is_empty() {
                        ui.label(
                            RichText::new("Bookmarks Bar — press Ctrl/Cmd+D to pin pages here")
                                .small()
                                .color(colors.text_muted),
                        );
                    } else {
                        ScrollArea::horizontal()
                            .id_salt("astralis_bookmarks_bar_scroll")
                            .scroll_bar_visibility(
                                egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                            )
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    for bm in pinned {
                                        let fav_icon = bookmark_favicon_icon(&bm.url);
                                        let title = truncate_text(&bm.title, 20);
                                        let item_resp = bookmark_bar_item_button(
                                            ui,
                                            fav_icon,
                                            &title,
                                            colors,
                                        )
                                        .on_hover_text(&bm.url);

                                        if item_resp.clicked()
                                            && let Ok(u) = Url::parse(&bm.url)
                                        {
                                            self.omnibox_dirty = false;
                                            engine.navigate_active(u);
                                        }
                                        if item_resp.middle_clicked()
                                            && let Ok(u) = Url::parse(&bm.url)
                                        {
                                            self.omnibox_dirty = false;
                                            engine.create_tab(u, engine.is_active_tab_private());
                                        }

                                        item_resp.context_menu(|ui| {
                                            if ui.button("Open in New Tab").clicked() {
                                                if let Ok(u) = Url::parse(&bm.url) {
                                                    self.omnibox_dirty = false;
                                                    engine.create_tab(
                                                        u,
                                                        engine.is_active_tab_private(),
                                                    );
                                                }
                                                ui.close();
                                            }
                                            if ui.button("Edit…").clicked() {
                                                open_editor_for = Some(bm.clone());
                                                ui.close();
                                            }
                                            if ui.button("Unpin from Bar").clicked() {
                                                unpin_id = Some(bm.id.clone());
                                                ui.close();
                                            }
                                            ui.separator();
                                            if ui.button("Delete").clicked() {
                                                delete_id = Some(bm.id.clone());
                                                ui.close();
                                            }
                                        });

                                        // Quick `+` open-in-new-tab mini button
                                        if icons::icon_button_with_tooltip(
                                            ui,
                                            Icon::Plus,
                                            9.5,
                                            Vec2::splat(16.0),
                                            colors.text_muted,
                                            colors.tab_hover_bg,
                                            true,
                                            "Open bookmark in new tab",
                                        )
                                        .clicked()
                                            && let Ok(u) = Url::parse(&bm.url)
                                        {
                                            self.omnibox_dirty = false;
                                            engine.create_tab(u, engine.is_active_tab_private());
                                        }
                                    }
                                });
                            });
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::icon_text_button(
                            ui,
                            Icon::StarFilled,
                            11.5,
                            "All",
                            colors.text_primary,
                            colors.accent,
                            Color32::TRANSPARENT,
                            colors.tab_hover_bg,
                            6,
                        )
                        .on_hover_text("Open Bookmarks Manager (astralis://bookmarks)")
                        .clicked()
                        {
                            self.omnibox_dirty = false;
                            let url = Url::parse("astralis://bookmarks").expect("valid URL");
                            engine.navigate_active(url);
                        }
                        if icons::icon_text_button(
                            ui,
                            Icon::Plus,
                            11.0,
                            "Pin",
                            colors.text_primary,
                            colors.text_secondary,
                            Color32::TRANSPARENT,
                            colors.tab_hover_bg,
                            6,
                        )
                        .on_hover_text("Bookmark current page to Bookmarks Bar (Ctrl/Cmd+D)")
                        .clicked()
                        {
                            trigger_bookmark = true;
                        }
                    });
                });
            });

        if let Some(bm) = open_editor_for {
            self.open_bookmark_editor(bm);
        }
        if let Some(id) = unpin_id {
            let _ = engine.profile.set_bookmark_pinned(&id, false);
            self.cache.invalidate_bookmarks();
        }
        if let Some(id) = delete_id {
            let _ = engine.profile.remove_bookmark_by_id(&id);
            self.cache.invalidate_bookmarks();
        }
        if trigger_bookmark {
            self.trigger_bookmark_active(engine);
        }
    }

    fn render_find_bar(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: astralis_theme::ChromeColors,
    ) {
        let frame = Frame::default()
            .fill(colors.panel_bg)
            .stroke(Stroke::new(1.0, colors.border))
            .inner_margin(egui::Margin::symmetric(10, 4));

        let mut close_requested = false;
        let mut trigger_search = false;
        let mut step_delta: i32 = 0;

        Panel::top("astralis_find_bar").frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Find:").small().strong());

                let find_id = Id::unique("astralis_find_input");
                let resp = ui.add(
                    TextEdit::singleline(&mut self.find_query)
                        .id(find_id)
                        .desired_width(240.0)
                        .hint_text("Find in page…"),
                );

                if self.find_focus_requested {
                    self.find_focus_requested = false;
                    resp.request_focus();
                    if let Some(mut state) = TextEditState::load(ui.ctx(), find_id) {
                        state.cursor.set_char_range(Some(CCursorRange::two(
                            CCursor::new(0),
                            CCursor::new(self.find_query.chars().count()),
                        )));
                        state.store(ui.ctx(), find_id);
                    }
                }

                if resp.changed() {
                    trigger_search = true;
                }

                let enter_pressed = ui.input(|i| i.key_pressed(Key::Enter));
                let shift_held = ui.input(|i| i.modifiers.shift);
                let esc_pressed = ui.input(|i| i.key_pressed(Key::Escape));

                if (resp.has_focus() || resp.lost_focus()) && enter_pressed {
                    if self.find_query != self.find_last_sent_query {
                        trigger_search = true;
                    } else if shift_held {
                        step_delta = -1;
                    } else {
                        step_delta = 1;
                    }
                    resp.request_focus();
                }
                if esc_pressed {
                    close_requested = true;
                }

                // Live match counter (`3 / 12`)
                let counter_text = format!("{} / {}", self.find_result.current, self.find_result.total);
                let counter_col = if !self.find_query.is_empty() && self.find_result.total == 0 {
                    colors.danger
                } else {
                    colors.text_secondary
                };
                ui.label(RichText::new(counter_text).monospace().small().color(counter_col));

                // Case-sensitive toggle
                if ui
                    .selectable_label(self.find_case_sensitive, "Aa")
                    .on_hover_text("Match case")
                    .clicked()
                {
                    self.find_case_sensitive = !self.find_case_sensitive;
                    trigger_search = true;
                }

                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::ChevronUp,
                    12.5,
                    Vec2::splat(24.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    true,
                    "Previous match (Shift+Enter)",
                )
                .clicked()
                {
                    step_delta = -1;
                }
                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::ChevronDown,
                    12.5,
                    Vec2::splat(24.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    true,
                    "Next match (Enter)",
                )
                .clicked()
                {
                    step_delta = 1;
                }

                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::Close,
                    11.5,
                    Vec2::splat(24.0),
                    colors.text_muted,
                    colors.tab_hover_bg,
                    true,
                    "Close Find bar (Esc)",
                )
                .clicked()
                {
                    close_requested = true;
                }
            });
        });

        if close_requested {
            self.close_find_bar(engine);
            return;
        }

        if trigger_search {
            self.find_last_sent_query = self.find_query.clone();
            if let Some(wv) = engine.active_webview() {
                let tx = self.find_tx.clone();
                let script = build_find_in_page_script(&self.find_query, self.find_case_sensitive);
                engine.eval_js_with_ui_notify(&wv, script, move |res| {
                    if let Ok(val) = res
                        && let Some(parsed) = parse_find_result(&val)
                    {
                        let _ = tx.send(parsed);
                    }
                });
            }
        } else if step_delta != 0
            && let Some(wv) = engine.active_webview()
        {
            let tx = self.find_tx.clone();
            let script = build_find_step_script(step_delta);
            engine.eval_js_with_ui_notify(&wv, script, move |res| {
                if let Ok(val) = res
                    && let Some(parsed) = parse_find_result(&val)
                {
                    let _ = tx.send(parsed);
                }
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_side_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_tab: DrawerTab,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        is_incognito: bool,
        file_dialog_out: &mut Option<FileDialogRequest>,
    ) {
        let frame = Frame::default()
            .fill(colors.panel_bg)
            .stroke(Stroke::new(1.0, colors.border))
            .inner_margin(egui::Margin::same(12));

        Panel::right("astralis_drawer")
            .resizable(true)
            .default_size(360.0)
            .min_size(280.0)
            .max_size(540.0)
            .frame(frame)
            .show(ui, |ui| {
                // Drawer header navigation tabs (wrapped cleanly for narrow widths)
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
                    for (tab, icon, label) in [
                        (DrawerTab::Bookmarks, Icon::StarFilled, "Bookmarks"),
                        (DrawerTab::History, Icon::History, "History"),
                        (DrawerTab::Passwords, Icon::Key, "Vault"),
                        (DrawerTab::Extensions, Icon::Extensions, "Ext"),
                        (DrawerTab::Themes, Icon::Palette, "Theme"),
                        (DrawerTab::Security, Icon::Shield, "Sec"),
                        (DrawerTab::System, Icon::Settings, "Sys"),
                    ] {
                        let selected = active_tab == tab;
                        let text_col = if selected {
                            colors.accent
                        } else {
                            colors.text_primary
                        };
                        let fill = if selected {
                            colors.accent.gamma_multiply(0.18)
                        } else {
                            Color32::TRANSPARENT
                        };
                        if icons::icon_text_button(
                            ui,
                            icon,
                            12.0,
                            label,
                            text_col,
                            text_col,
                            fill,
                            colors.tab_hover_bg,
                            6,
                        )
                        .clicked()
                        {
                            if active_tab != tab {
                                self.invalidate_cache_for_drawer(tab);
                            }
                            self.active_drawer = Some(tab);
                        }
                    }
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        11.5,
                        Vec2::splat(24.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Close sidebar",
                    )
                    .clicked()
                    {
                        self.active_drawer = None;
                    }
                });
                ui.separator();

                ScrollArea::vertical().show(ui, |ui| match active_tab {
                    DrawerTab::Bookmarks => {
                        self.render_bookmarks_drawer(
                            ui,
                            engine,
                            active_meta,
                            colors,
                            file_dialog_out,
                        );
                    }
                    DrawerTab::History => self.render_history_drawer(ui, engine, colors),
                    DrawerTab::Passwords => self.render_passwords_drawer(
                        ui,
                        engine,
                        active_meta,
                        colors,
                        file_dialog_out,
                    ),
                    DrawerTab::Extensions => {
                        self.render_extensions_drawer(ui, engine, file_dialog_out);
                    }
                    DrawerTab::Themes => self.render_themes_drawer(ui, engine, colors, is_incognito),
                    DrawerTab::Security => self.render_security_drawer(ui, engine),
                    DrawerTab::System => {
                        self.render_system_drawer(ui, engine, colors, file_dialog_out);
                    }
                });
            });
    }

    fn render_bookmarks_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        file_dialog_out: &mut Option<FileDialogRequest>,
    ) {
        self.cache.ensure_bookmarks(&engine.profile);

        ui.horizontal(|ui| {
            ui.heading("Bookmarks");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Open Page").clicked() {
                    self.omnibox_dirty = false;
                    let url = Url::parse("astralis://bookmarks").expect("valid URL");
                    engine.navigate_active(url);
                }
            });
        });

        if let Some(ref msg) = self.bm_status_msg {
            ui.label(RichText::new(msg).small().color(colors.text_secondary));
        }

        let mut bar_vis = self.bookmarks_bar_visible;
        if ui.checkbox(&mut bar_vis, "Show Bookmarks Bar (Ctrl/Cmd+Shift+B)").changed() {
            self.bookmarks_bar_visible = bar_vis;
            engine.profile.set_bookmarks_bar_visible(bar_vis);
        }

        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                TextEdit::singleline(&mut self.bm_search)
                    .hint_text("Filter title, URL, folder…"),
            );
        });

        // Folder filter pills (served from cache)
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.bm_selected_folder.is_empty(), "All")
                .clicked()
            {
                self.bm_selected_folder.clear();
            }
            for folder in &self.cache.cached_bookmark_folders {
                if ui
                    .selectable_label(self.bm_selected_folder == *folder, folder)
                    .clicked()
                {
                    self.bm_selected_folder = folder.clone();
                }
            }
        });
        ui.separator();

        let query = self.bm_search.trim().to_ascii_lowercase();
        let mut delete_id: Option<String> = None;
        let mut toggle_pin: Option<(String, bool)> = None;
        let mut edit_bm: Option<BookmarkEntry> = None;
        let mut any_matched = false;

        for bm in &self.cache.cached_bookmarks {
            if !self.bm_selected_folder.is_empty() && bm.folder != self.bm_selected_folder {
                continue;
            }
            if !query.is_empty()
                && !bm.title.to_ascii_lowercase().contains(&query)
                && !bm.url.to_ascii_lowercase().contains(&query)
                && !bm.folder.to_ascii_lowercase().contains(&query)
            {
                continue;
            }
            any_matched = true;
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    let title_btn = ui.add(
                        Button::new(RichText::new(truncate_text(&bm.title, 26)).strong())
                            .frame(false),
                    );
                    if title_btn.clicked()
                        && let Ok(u) = Url::parse(&bm.url)
                    {
                        self.omnibox_dirty = false;
                        engine.navigate_active(u);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::icon_button_with_tooltip(
                            ui,
                            Icon::Close,
                            10.0,
                            Vec2::splat(20.0),
                            colors.text_muted,
                            colors.tab_hover_bg,
                            true,
                            "Delete bookmark",
                        )
                        .clicked()
                        {
                            delete_id = Some(bm.id.clone());
                        }
                        if ui.small_button("Edit").clicked() {
                            edit_bm = Some(bm.clone());
                        }
                        let (pin_icon, pin_col, pin_tip) = if bm.pinned {
                            (Icon::StarFilled, colors.accent, "Unpin from Bookmarks Bar")
                        } else {
                            (Icon::StarOutline, colors.text_muted, "Pin to Bookmarks Bar")
                        };
                        if icons::icon_button_with_tooltip(
                            ui,
                            pin_icon,
                            12.0,
                            Vec2::splat(20.0),
                            pin_col,
                            colors.tab_hover_bg,
                            true,
                            pin_tip,
                        )
                        .clicked()
                        {
                            toggle_pin = Some((bm.id.clone(), !bm.pinned));
                        }
                        if ui
                            .small_button("+Tab")
                            .on_hover_text("Open in new tab")
                            .clicked()
                            && let Ok(u) = Url::parse(&bm.url)
                        {
                            self.omnibox_dirty = false;
                            engine.create_tab(u, engine.is_active_tab_private());
                        }
                    });
                });
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    icons::inline_icon(ui, Icon::Folder, 11.5, colors.text_muted);
                    ui.label(
                        RichText::new(format!("{} · {}", bm.folder, truncate_text(&bm.url, 44)))
                            .small()
                            .color(colors.text_muted),
                    );
                });
            });
        }

        if !any_matched {
            ui.label(
                RichText::new("No matching bookmarks.")
                    .small()
                    .color(colors.text_muted),
            );
        }

        if let Some(id) = delete_id {
            let _ = engine.profile.remove_bookmark_by_id(&id);
            self.cache.invalidate_bookmarks();
            self.bm_status_msg = Some("Deleted bookmark.".to_string());
        }
        if let Some((id, pinned)) = toggle_pin {
            let _ = engine.profile.set_bookmark_pinned(&id, pinned);
            self.cache.invalidate_bookmarks();
        }
        if let Some(bm) = edit_bm {
            self.open_bookmark_editor(bm);
        }

        ui.separator();
        ui.collapsing("Add Bookmark", |ui| {
            if ui.small_button("Fill from Current Page").clicked()
                && let Some(meta) = active_meta
            {
                self.bm_new_title = meta.title.clone();
                if let Some(ref u) = meta.url {
                    self.bm_new_url = u.as_str().to_string();
                }
            }
            ui.horizontal(|ui| {
                ui.label("Title:");
                ui.text_edit_singleline(&mut self.bm_new_title);
            });
            ui.horizontal(|ui| {
                ui.label("URL:");
                ui.text_edit_singleline(&mut self.bm_new_url);
            });
            ui.horizontal(|ui| {
                ui.label("Folder:");
                ui.text_edit_singleline(&mut self.bm_new_folder);
            });
            ui.checkbox(&mut self.bm_new_pinned, "Pin to Bookmarks Bar");
            if ui.button("Save Bookmark").clicked() && !self.bm_new_url.trim().is_empty() {
                match engine.profile.add_bookmark_in_folder(
                    self.bm_new_title.clone(),
                    self.bm_new_url.clone(),
                    self.bm_new_folder.clone(),
                    self.bm_new_pinned,
                ) {
                    Ok(_) => {
                        self.cache.invalidate_bookmarks();
                        self.bm_new_title.clear();
                        self.bm_new_url.clear();
                        self.bm_status_msg = Some("Bookmark saved.".to_string());
                    }
                    Err(err) => {
                        self.bm_status_msg = Some(format!("Failed to save bookmark: {err}"));
                    }
                }
            }
        });

        ui.separator();
        ui.label(RichText::new("Import & Export Bookmarks").strong());
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Auto-Import from Browser…")
                .on_hover_text("Discover and import bookmarks, history, and passwords from Chrome, Edge, Brave, Firefox, or Safari")
                .clicked()
            {
                self.open_first_run_wizard(Arc::clone(&engine.profile), false);
            }
            if ui
                .add_enabled(
                    !self.file_dialog_busy,
                    Button::new("Import Bookmarks HTML…"),
                )
                .on_hover_text("Pick a Netscape Bookmarks HTML file to import")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::import_bookmarks_html());
            }
            if ui
                .add_enabled(
                    !self.file_dialog_busy,
                    Button::new("Export Bookmarks HTML…"),
                )
                .on_hover_text("Save all bookmarks to a Netscape Bookmarks HTML file")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::export_bookmarks_html());
            }
        });
        if let Some(ref msg) = self.bm_status_msg {
            ui.label(RichText::new(msg).small().color(colors.text_secondary));
        }

        let manual_bm_icon = if self.show_manual_bm_paths {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        };
        if icons::icon_text_button(
            ui,
            manual_bm_icon,
            10.5,
            "Manual file path…",
            colors.text_secondary,
            colors.text_muted,
            Color32::TRANSPARENT,
            colors.tab_hover_bg,
            6,
        )
        .clicked()
        {
            self.show_manual_bm_paths = !self.show_manual_bm_paths;
        }
        if self.show_manual_bm_paths {
            ui.label(RichText::new("HTML file path:").small());
            ui.text_edit_singleline(&mut self.bm_html_path);
            ui.horizontal(|ui| {
                if ui.button("Import HTML").clicked() && !self.bm_html_path.trim().is_empty() {
                    let path = PathBuf::from(self.bm_html_path.trim());
                    match fs::read_to_string(&path)
                        .map_err(|e| anyhow::anyhow!(e))
                        .and_then(|html| engine.profile.import_bookmarks_html(&html))
                    {
                        Ok(n) => {
                            self.cache.invalidate_bookmarks();
                            if n > 0 {
                                engine.reload_internal_pages();
                            }
                            self.bm_status_msg = Some(format!(
                                "Imported {n} bookmark(s) from '{}'.",
                                path.display()
                            ));
                        }
                        Err(err) => {
                            self.bm_status_msg = Some(format!("Import failed: {err}"));
                        }
                    }
                }
                if ui.button("Export HTML").clicked() && !self.bm_html_path.trim().is_empty() {
                    let path = PathBuf::from(self.bm_html_path.trim());
                    let html = engine.profile.export_bookmarks_html();
                    match fs::write(&path, html) {
                        Ok(()) => {
                            self.bm_status_msg =
                                Some(format!("Exported bookmarks to '{}'.", path.display()));
                        }
                        Err(err) => {
                            self.bm_status_msg = Some(format!("Export failed: {err}"));
                        }
                    }
                }
            });
        }
    }

    fn render_history_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: astralis_theme::ChromeColors,
    ) {
        ui.horizontal(|ui| {
            ui.heading("History");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Open Page").clicked() {
                    self.omnibox_dirty = false;
                    let url = Url::parse("astralis://history").expect("valid URL");
                    engine.navigate_active(url);
                }
            });
        });

        if let Some(ref msg) = self.hist_status_msg {
            ui.label(RichText::new(msg).small().color(colors.text_secondary));
        }

        ui.horizontal(|ui| {
            if ui.button("Clear History").clicked() {
                match engine.profile.clear_history() {
                    Ok(()) => self.hist_status_msg = Some("Cleared browsing history.".to_string()),
                    Err(err) => self.hist_status_msg = Some(format!("Clear failed: {err}")),
                }
            }
            let closed_count = engine.closed_tabs_count();
            if ui
                .add_enabled(
                    closed_count > 0,
                    Button::new(format!("Reopen Closed ({closed_count})")),
                )
                .on_hover_text("Reopen last closed tab (Ctrl/Cmd+Shift+T)")
                .clicked()
            {
                self.omnibox_dirty = false;
                engine.reopen_closed_tab();
            }
        });

        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.add(
                TextEdit::singleline(&mut self.hist_search).hint_text("Filter history…"),
            );
        });
        ui.separator();

        let query = self.hist_search.trim().to_ascii_lowercase();
        let mut entries = engine.profile.list_history();
        entries.reverse(); // Newest first

        let filtered: Vec<_> = entries
            .into_iter()
            .filter(|e| {
                query.is_empty()
                    || e.title.to_ascii_lowercase().contains(&query)
                    || e.url.to_ascii_lowercase().contains(&query)
            })
            .take(150)
            .collect();

        if filtered.is_empty() {
            ui.label(
                RichText::new("No history entries match.")
                    .small()
                    .color(colors.text_muted),
            );
            return;
        }

        for entry in filtered {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    let btn = ui.add(
                        Button::new(RichText::new(truncate_text(&entry.title, 26)).strong())
                            .frame(false),
                    );
                    if btn.clicked()
                        && let Ok(u) = Url::parse(&entry.url)
                    {
                        self.omnibox_dirty = false;
                        engine.navigate_active(u);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::icon_button_with_tooltip(
                            ui,
                            Icon::Close,
                            10.0,
                            Vec2::splat(20.0),
                            colors.text_muted,
                            colors.tab_hover_bg,
                            true,
                            "Remove entry",
                        )
                        .clicked()
                        {
                            let _ = engine
                                .profile
                                .remove_history_entry(&entry.url, entry.visited_at_unix);
                        }
                        if ui
                            .small_button("+Tab")
                            .on_hover_text("Open in new tab")
                            .clicked()
                            && let Ok(u) = Url::parse(&entry.url)
                        {
                            self.omnibox_dirty = false;
                            engine.create_tab(u, engine.is_active_tab_private());
                        }
                    });
                });
                ui.label(
                    RichText::new(format!(
                        "{} · {}",
                        format_unix_timestamp(entry.visited_at_unix),
                        truncate_text(&entry.url, 40)
                    ))
                    .small()
                    .color(colors.text_muted),
                );
            });
        }
    }

    fn render_bookmark_editor_modal(&mut self, ctx: &egui::Context, engine: &Rc<BrowserEngine>) {
        let Some(mut editor) = self.bookmark_editor.take() else {
            return;
        };

        self.cache.ensure_bookmarks(&engine.profile);

        let mut keep_open = true;
        let mut save_clicked = false;
        let mut remove_clicked = false;

        Modal::new(Id::unique("astralis_bookmark_editor_modal")).show(ctx, |ui| {
            ui.set_min_width(340.0);
            ui.heading("Edit Bookmark");
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                ui.label("Title:  ");
                let resp = ui.add(
                    TextEdit::singleline(&mut editor.title).desired_width(250.0),
                );
                if editor.focus_title {
                    editor.focus_title = false;
                    resp.request_focus();
                }
            });
            ui.horizontal(|ui| {
                ui.label("URL:   ");
                ui.add(TextEdit::singleline(&mut editor.url).desired_width(250.0));
            });
            ui.horizontal(|ui| {
                ui.label("Folder:");
                ui.add(TextEdit::singleline(&mut editor.folder).desired_width(250.0));
            });
            ui.horizontal_wrapped(|ui| {
                for f in &self.cache.cached_bookmark_folders {
                    if ui.selectable_label(editor.folder == *f, f).clicked() {
                        editor.folder = f.clone();
                    }
                }
            });
            ui.checkbox(&mut editor.pinned, "Show on Bookmarks Bar");
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                if ui.button("Done").clicked() || ui.input(|i| i.key_pressed(Key::Enter)) {
                    save_clicked = true;
                    keep_open = false;
                }
                if ui.button("Remove Bookmark").clicked() {
                    remove_clicked = true;
                    keep_open = false;
                }
                if ui.button("Cancel").clicked() || ui.input(|i| i.key_pressed(Key::Escape)) {
                    keep_open = false;
                }
            });
        });

        if remove_clicked {
            let _ = engine.profile.remove_bookmark_by_id(&editor.id);
            self.cache.invalidate_bookmarks();
        } else if save_clicked {
            let _ = engine.profile.update_bookmark(
                &editor.id,
                editor.title.clone(),
                editor.url.clone(),
                editor.folder.clone(),
                editor.pinned,
            );
            self.cache.invalidate_bookmarks();
        }

        if keep_open {
            self.bookmark_editor = Some(editor);
        }
    }

    fn render_passwords_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        file_dialog_out: &mut Option<FileDialogRequest>,
    ) {
        ui.heading("Passwords & Passkeys");

        if let Some(ref msg) = self.pw_status_msg {
            let status_color = if self.pw_status_is_warning {
                colors.warning
            } else {
                colors.text_secondary
            };
            ui.label(RichText::new(msg).small().color(status_color));
        }

        // Quick autofill section for current site
        let current_url = active_meta.and_then(|m| m.url.as_ref());
        let current_host = current_url
            .and_then(|u| u.host_str())
            .unwrap_or("current page");
        let mut matching_ids: HashSet<String> = HashSet::new();
        if let Some(url) = current_url {
            let matches: Vec<PasswordEntry> = engine
                .profile
                .vault
                .read()
                .find_passwords_for_url(url)
                .into_iter()
                .cloned()
                .collect();
            for m in &matches {
                matching_ids.insert(m.id.clone());
            }
            if !matches.is_empty() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("Matches for current page ({})", matches.len())).strong(),
                );
                let mut fill_match: Option<PasswordEntry> = None;
                for entry in matches {
                    ui.horizontal(|ui| {
                        ui.label(format!("{} ({})", entry.title, entry.username));
                        if ui.button("Autofill").clicked() {
                            fill_match = Some(entry);
                        }
                    });
                }
                if let Some(entry) = fill_match {
                    self.execute_fill_password_entry(engine, &entry, AutofillFillMode::Auto);
                }
                ui.separator();
            }
        }

        // Search box
        ui.horizontal(|ui| {
            ui.label("Search:");
            ui.text_edit_singleline(&mut self.pw_search);
        });

        let entries: Vec<PasswordEntry> = {
            let vault = engine.profile.vault.read();
            if self.pw_search.trim().is_empty() {
                vault.passwords().to_vec()
            } else {
                vault
                    .search_passwords(&self.pw_search)
                    .into_iter()
                    .cloned()
                    .collect()
            }
        };

        let mut delete_id: Option<String> = None;
        let mut fill_entry: Option<PasswordEntry> = None;
        for entry in &entries {
            let is_origin_match = matching_ids.contains(&entry.id);
            let confirming_this =
                self.pw_drawer_cross_origin_confirm_id.as_deref() == Some(entry.id.as_str());
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.strong(&entry.title);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Delete").clicked() {
                            delete_id = Some(entry.id.clone());
                        }
                        if ui.button("Fill").clicked() {
                            if is_origin_match {
                                self.pw_drawer_cross_origin_confirm_id = None;
                                fill_entry = Some(entry.clone());
                            } else {
                                self.pw_drawer_cross_origin_confirm_id = Some(entry.id.clone());
                            }
                        }
                    });
                });
                ui.label(RichText::new(format!("{} · {}", entry.origin, entry.username)).small());
                if confirming_this && !is_origin_match {
                    ui.add_space(4.0);
                    Frame::NONE
                        .fill(colors.warning.gamma_multiply(0.14))
                        .stroke(Stroke::new(0.85, colors.warning))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Different site ({}) — fill credentials onto '{}' anyway?",
                                    entry.origin, current_host
                                ))
                                .small()
                                .color(colors.warning),
                            );
                            ui.horizontal(|ui| {
                                if ui.button("Confirm Fill").clicked() {
                                    self.pw_drawer_cross_origin_confirm_id = None;
                                    fill_entry = Some(entry.clone());
                                }
                                if ui.button("Cancel").clicked() {
                                    self.pw_drawer_cross_origin_confirm_id = None;
                                }
                            });
                        });
                }
            });
        }
        if let Some(entry) = fill_entry {
            self.execute_fill_password_entry(engine, &entry, AutofillFillMode::Auto);
        }
        if let Some(id) = delete_id {
            if self.pw_drawer_cross_origin_confirm_id.as_deref() == Some(id.as_str()) {
                self.pw_drawer_cross_origin_confirm_id = None;
            }
            engine.profile.vault.write().delete_password(&id);
            let _ = engine.profile.save_vault();
            self.cache.invalidate_vault();
            self.pw_status_is_warning = false;
            self.pw_status_msg = Some("Deleted password entry.".to_string());
        }

        ui.separator();
        ui.collapsing("Add Password & Generator", |ui| {
            ui.horizontal(|ui| {
                ui.label("Title:");
                ui.text_edit_singleline(&mut self.pw_new_title);
            });
            ui.horizontal(|ui| {
                ui.label("URL:");
                ui.text_edit_singleline(&mut self.pw_new_url);
            });
            ui.horizontal(|ui| {
                ui.label("User:");
                ui.text_edit_singleline(&mut self.pw_new_username);
            });
            ui.horizontal(|ui| {
                ui.label("Pass:");
                ui.add(TextEdit::singleline(&mut self.pw_new_password).password(true));
                if ui.button("Generate").clicked()
                    && let Ok(pw) = Vault::generate_password(PasswordGenOptions::default())
                {
                    self.pw_new_password = pw;
                }
            });
            if ui.button("Save Login").clicked() && !self.pw_new_password.is_empty() {
                let raw_url = self.pw_new_url.trim();
                let normalized_url = if !raw_url.is_empty()
                    && !raw_url.contains("://")
                    && !raw_url.chars().any(char::is_whitespace)
                    && !raw_url.starts_with("about:")
                    && !raw_url.starts_with("mailto:")
                {
                    format!("https://{raw_url}")
                } else {
                    raw_url.to_string()
                };
                let origin = Url::parse(&normalized_url)
                    .map(|u| astralis_vault::normalize_origin(&u))
                    .unwrap_or_else(|_| normalized_url.clone());
                let title = if self.pw_new_title.trim().is_empty() {
                    origin.clone()
                } else {
                    self.pw_new_title.clone()
                };
                engine.profile.vault.write().add_password(PasswordEntry {
                    id: String::new(),
                    title,
                    origin,
                    url: normalized_url,
                    username: self.pw_new_username.clone(),
                    password: self.pw_new_password.clone(),
                    totp_secret: None,
                    notes: String::new(),
                    tags: Vec::new(),
                    created_at: String::new(),
                    updated_at: String::new(),
                });
                let _ = engine.profile.save_vault();
                self.cache.invalidate_vault();
                self.pw_new_title.clear();
                self.pw_new_url.clear();
                self.pw_new_username.clear();
                self.pw_new_password.clear();
                self.pw_status_is_warning = false;
                self.pw_status_msg = Some("Saved encrypted login to vault.".to_string());
            }
        });

        ui.separator();
        let passkeys = engine.profile.vault.read().passkeys().to_vec();
        ui.label(RichText::new(format!("Saved Passkeys ({})", passkeys.len())).strong());
        for pk in &passkeys {
            ui.label(
                RichText::new(format!(
                    "• {} — {} ({}, signs: {})",
                    pk.rp_id, pk.user_name, pk.algorithm, pk.sign_count
                ))
                .small(),
            );
        }

        ui.separator();
        ui.label(RichText::new("Import & Export Vault").strong());
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Auto-Import from Browser…")
                .on_hover_text("Discover and import passwords, bookmarks, and history from Chrome, Edge, Brave, Firefox, or Safari")
                .clicked()
            {
                self.open_first_run_wizard(Arc::clone(&engine.profile), false);
            }
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Import Passwords…"))
                .on_hover_text(
                    "Import from Chrome/Edge/Brave/Opera/Vivaldi CSV, Firefox CSV/logins.json, \
                     Safari CSV, Bitwarden JSON/CSV, .avault backup, or Chromium Login Data",
                )
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::import_passwords());
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Duplicates:").small().color(colors.text_secondary));
            for (policy, label) in [
                (ImportConflictPolicy::SkipDuplicates, "Skip duplicates"),
                (ImportConflictPolicy::Overwrite, "Overwrite"),
                (ImportConflictPolicy::KeepBoth, "Keep both"),
            ] {
                if ui
                    .selectable_label(self.pw_conflict_policy == policy, RichText::new(label).small())
                    .clicked()
                {
                    self.pw_conflict_policy = policy;
                }
            }
        });

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Export Chrome CSV…"))
                .on_hover_text("Export passwords in Chrome/Edge/Brave-compatible CSV format (0600 permissions)")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::export_passwords_csv());
            }
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Export Encrypted .avault…"))
                .on_hover_text("Export Argon2id + XChaCha20-Poly1305 encrypted .avault archive")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::export_vault_avault());
            }
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Export JSON…"))
                .on_hover_text("Export canonical Astralis vault JSON (0600 permissions)")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::export_vault_json());
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new(".avault passphrase:").small());
            ui.add(
                TextEdit::singleline(&mut self.pw_export_passphrase)
                    .password(true)
                    .hint_text("Optional custom backup passphrase…"),
            );
        });

        let manual_pw_icon = if self.show_manual_pw_paths {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        };
        if icons::icon_text_button(
            ui,
            manual_pw_icon,
            10.5,
            "Manual file path…",
            colors.text_secondary,
            colors.text_muted,
            Color32::TRANSPARENT,
            colors.tab_hover_bg,
            6,
        )
        .clicked()
        {
            self.show_manual_pw_paths = !self.show_manual_pw_paths;
        }
        if self.show_manual_pw_paths {
            ui.label(
                RichText::new("Import file (CSV / JSON / .avault / Chromium Login Data):")
                    .small(),
            );
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.pw_import_path);
                if ui.button("Import").clicked() && !self.pw_import_path.trim().is_empty() {
                    let path = PathBuf::from(self.pw_import_path.trim());
                    let opts = ImportOptions {
                        conflict_policy: self.pw_conflict_policy,
                        ..ImportOptions::default()
                    };
                    let display_name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file");
                    match engine.profile.import_passwords_from_file(&path, &opts) {
                        Ok(rep) => {
                            self.cache.invalidate_vault();
                            if rep.imported > 0 || rep.updated > 0 {
                                engine.reload_internal_pages();
                            }
                            self.pw_status_is_warning = rep.failed > 0
                                || rep.locked_app_bound > 0
                                || rep.locked_keyring > 0;
                            self.pw_status_msg =
                                Some(format_password_import_status(display_name, &rep));
                        }
                        Err(err) => {
                            self.pw_status_is_warning = true;
                            self.pw_status_msg = Some(format!("Import error: {err}"));
                        }
                    }
                }
            });

            ui.label(RichText::new("Export destination path:").small());
            ui.text_edit_singleline(&mut self.pw_export_path);
            ui.horizontal_wrapped(|ui| {
                let has_path = !self.pw_export_path.trim().is_empty();
                if ui.add_enabled(has_path, Button::new("Save CSV")).clicked() {
                    let path = PathBuf::from(self.pw_export_path.trim());
                    match engine.profile.export_passwords_csv_file(&path) {
                        Ok(()) => {
                            self.pw_status_is_warning = false;
                            self.pw_status_msg =
                                Some(format!("Exported Chrome CSV to '{}'.", path.display()));
                        }
                        Err(err) => {
                            self.pw_status_is_warning = true;
                            self.pw_status_msg = Some(format!("CSV export error: {err}"));
                        }
                    }
                }
                if ui
                    .add_enabled(has_path, Button::new("Save .avault"))
                    .clicked()
                {
                    let path = PathBuf::from(self.pw_export_path.trim());
                    let custom = self.pw_export_passphrase.trim().to_string();
                    let pass_opt = (!custom.is_empty()).then_some(custom.as_str());
                    match engine.profile.export_vault_file(&path, pass_opt) {
                        Ok(()) => {
                            self.pw_export_passphrase.clear();
                            self.pw_status_is_warning = false;
                            self.pw_status_msg =
                                Some(format!("Exported .avault to '{}'.", path.display()));
                        }
                        Err(err) => {
                            self.pw_status_is_warning = true;
                            self.pw_status_msg = Some(format!(".avault export error: {err}"));
                        }
                    }
                }
                if ui.add_enabled(has_path, Button::new("Save JSON")).clicked() {
                    let path = PathBuf::from(self.pw_export_path.trim());
                    match engine.profile.export_vault_json_file(&path) {
                        Ok(()) => {
                            self.pw_status_is_warning = false;
                            self.pw_status_msg =
                                Some(format!("Exported vault JSON to '{}'.", path.display()));
                        }
                        Err(err) => {
                            self.pw_status_is_warning = true;
                            self.pw_status_msg = Some(format!("JSON export error: {err}"));
                        }
                    }
                }
            });
        }
    }

    fn render_extensions_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        file_dialog_out: &mut Option<FileDialogRequest>,
    ) {
        ui.heading("Extensions (MV2 / MV3)");

        if let Some(ref msg) = self.ext_status_msg {
            ui.label(RichText::new(msg).small());
        }

        ui.label("Load extension (unpacked dir, .zip, .xpi, or .crx):");
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Browse File…"))
                .on_hover_text("Pick a .zip, .xpi, or .crx extension package")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::load_extension_file());
            }
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Browse Folder…"))
                .on_hover_text("Pick an unpacked extension directory containing manifest.json")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::load_extension_folder());
            }
        });
        ui.horizontal(|ui| {
            ui.text_edit_singleline(&mut self.ext_load_path);
            if ui.button("Load").clicked() && !self.ext_load_path.trim().is_empty() {
                let path = PathBuf::from(self.ext_load_path.trim());
                match engine.profile.install_extension_from_path(&path) {
                    Ok(ext_id) => {
                        engine.refresh_extension_user_contents();
                        self.cache.invalidate_extensions();
                        self.ext_status_msg = Some(format!("Installed extension '{ext_id}'."));
                        self.ext_load_path.clear();
                    }
                    Err(err) => {
                        self.ext_status_msg = Some(format!("Install failed: {err}"));
                    }
                }
            }
        });
        ui.separator();

        self.cache.ensure_extensions(&engine.profile);
        if self.cache.cached_extensions.is_empty() {
            ui.label("No extensions installed.");
            return;
        }

        let mut changed = false;
        for ext in &self.cache.cached_extensions {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.strong(&ext.name);
                    ui.label(RichText::new(format!("MV{}", ext.manifest_version.as_u32())).small());
                    ui.label(RichText::new(format!("v{}", ext.version)).small());
                    if let Ok(action) = engine.profile.extensions.get_action_state(&ext.id, None)
                        && !action.badge_text.is_empty()
                    {
                        ui.label(RichText::new(format!("[{}]", action.badge_text)).strong());
                    }
                });
                ui.label(RichText::new(&ext.id).monospace().small());
                if let Some(ref desc) = ext.description {
                    ui.label(RichText::new(desc).small());
                }
                ui.horizontal(|ui| {
                    let mut enabled = ext.enabled;
                    if ui.checkbox(&mut enabled, "Enabled").changed() {
                        let _ = engine.profile.extensions.set_enabled(&ext.id, enabled);
                        changed = true;
                    }
                    let mut incognito = ext.allow_in_incognito;
                    if ui.checkbox(&mut incognito, "Allow Incognito").changed() {
                        let _ = engine
                            .profile
                            .extensions
                            .set_allow_in_incognito(&ext.id, incognito);
                        changed = true;
                    }
                    if ui.button("Uninstall").clicked() {
                        let _ = engine.profile.uninstall_extension(&ext.id);
                        changed = true;
                    }
                });
            });
        }

        if changed {
            engine.refresh_extension_user_contents();
            self.cache.invalidate_extensions();
        }
    }

    fn render_themes_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        _colors: ChromeColors,
        _is_incognito: bool,
    ) {
        ui.heading("Themes");
        if let Some(ref msg) = self.theme_status_msg {
            ui.label(RichText::new(msg).small());
        }

        ui.label(
            RichText::new(format!(
                "Custom themes folder: {}",
                engine.profile.config_dir.join("themes").display()
            ))
            .small(),
        );

        if ui.button("Reload Custom Themes").clicked() {
            match engine.profile.reload_themes() {
                Ok(count) => {
                    self.cache.invalidate_theme();
                    self.theme_status_msg = Some(format!("Loaded {count} custom theme(s)."));
                }
                Err(err) => {
                    self.theme_status_msg = Some(format!("Reload failed: {err}"));
                }
            }
        }
        ui.separator();

        let (active_id, themes): (String, Vec<_>) = {
            let mgr = engine.profile.themes.read();
            (
                mgr.active_id().to_string(),
                mgr.list_themes().into_iter().cloned().collect(),
            )
        };

        for theme in themes {
            let is_active = theme.id == active_id;
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(is_active, RichText::new(&theme.name).strong())
                        .clicked()
                    {
                        if let Err(err) = engine.profile.set_active_theme(&theme.id) {
                            self.theme_status_msg = Some(format!("Theme error: {err}"));
                        } else {
                            self.cache.invalidate_theme();
                            engine.notify_all_webviews_theme();
                            self.theme_status_msg =
                                Some(format!("Activated theme '{}'.", theme.name));
                        }
                    }
                    ui.label(RichText::new(format!("({:?})", theme.variant)).small());
                });
                ui.horizontal(|ui| {
                    for hex in [
                        theme.palette.window_bg,
                        theme.palette.toolbar_bg,
                        theme.palette.accent,
                        theme.palette.incognito_accent,
                    ] {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
                        ui.painter()
                            .rect_filled(rect, CornerRadius::same(3), hex.to_egui());
                    }
                });
            });
        }
    }

    fn render_security_drawer(&mut self, ui: &mut Ui, engine: &Rc<BrowserEngine>) {
        ui.heading("Security & Privacy");

        let mut mode = engine.profile.https_policy.mode();
        ui.label(RichText::new("HTTPS Enforcement Mode").strong());
        ui.horizontal(|ui| {
            if ui
                .selectable_label(mode == HttpsMode::HttpsFirst, "HTTPS-First")
                .clicked()
            {
                mode = HttpsMode::HttpsFirst;
                engine.profile.https_policy.set_mode(mode);
            }
            if ui
                .selectable_label(mode == HttpsMode::HttpsOnly, "HTTPS-Only")
                .clicked()
            {
                mode = HttpsMode::HttpsOnly;
                engine.profile.https_policy.set_mode(mode);
            }
            if ui
                .selectable_label(mode == HttpsMode::Permissive, "Permissive")
                .clicked()
            {
                mode = HttpsMode::Permissive;
                engine.profile.https_policy.set_mode(mode);
            }
        });

        ui.separator();
        ui.label(RichText::new("Tracker & Content Blocker").strong());
        let mut blocker_enabled = engine.profile.content_blocker.is_enabled();
        if ui
            .checkbox(&mut blocker_enabled, "Enable Tracker & Malware Blocker")
            .changed()
        {
            engine.profile.content_blocker.set_enabled(blocker_enabled);
        }
        ui.label(format!(
            "Active rules: {} · Requests blocked: {}",
            engine.profile.content_blocker.rule_count(),
            engine.profile.content_blocker.blocked_count()
        ));

        ui.separator();
        let cache_stats = engine.profile.cache.stats();
        ui.label(RichText::new("Encrypted Cache & Data").strong());
        ui.label(format!(
            "Cache entries: {} ({:.1} KiB encrypted)",
            cache_stats.entry_count,
            cache_stats.total_encrypted_bytes as f64 / 1024.0
        ));
        ui.label(format!(
            "Cache hits: {} · misses: {}",
            cache_stats.hits, cache_stats.misses
        ));
        ui.label(format!("Encrypted cookies stored: {}", engine.profile.cookies.len()));

        ui.horizontal(|ui| {
            if ui.button("Clear Cache").clicked() {
                let _ = engine.profile.cache.clear();
            }
            if ui.button("Clear Cookies").clicked() {
                engine.clear_all_cookies();
            }
        });

        ui.add_space(6.0);
        if ui.button("Purge All Incognito Data").clicked() {
            engine.close_all_private_tabs();
            self.cache.invalidate_bookmarks();
        }
    }

    fn render_system_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
        file_dialog_out: &mut Option<FileDialogRequest>,
    ) {
        ui.heading("Media, DRM & System");
        ui.label(format!("Astralis v{}", crate::VERSION));
        ui.label(format!("Profile: {}", engine.profile.profile_name));
        ui.label(format!("Keyring: {}", engine.profile.keyring_backend));
        ui.add_space(4.0);
        if icons::icon_text_button(
            ui,
            Icon::Import,
            13.0,
            "Import from Another Browser…",
            colors.text_primary,
            colors.accent,
            colors.input_bg,
            colors.tab_hover_bg,
            8,
        )
        .on_hover_text("Discover and import bookmarks, history, and passwords from Chrome, Edge, Brave, Firefox, or Safari")
        .clicked()
        {
            self.open_first_run_wizard(Arc::clone(&engine.profile), false);
        }

        ui.separator();
        ui.label(RichText::new("Graphics & Hardware Acceleration").strong());
        let page_col = if self.graphics_accel.hardware_rendering {
            colors.accent
        } else {
            colors.warning
        };
        ui.horizontal_wrapped(|ui| {
            ui.label("Page rendering:");
            ui.label(
                RichText::new(self.graphics_accel.page_rendering_label())
                    .strong()
                    .color(page_col),
            );
        });
        ui.label(format!("GPU renderer: {}", self.graphics_accel.gl_renderer));
        if !self.graphics_accel.gl_vendor.is_empty() || !self.graphics_accel.gl_version.is_empty() {
            ui.label(
                RichText::new(format!(
                    "Vendor: {} · OpenGL: {}",
                    self.graphics_accel.gl_vendor, self.graphics_accel.gl_version
                ))
                .small()
                .color(colors.text_muted),
            );
        }
        let video_col = if self.graphics_accel.gl_video_active
            || (cfg!(feature = "media-gstreamer")
                && !self.graphics_accel.is_headless
                && (cfg!(target_os = "macos") || cfg!(target_os = "windows")))
        {
            colors.accent
        } else {
            colors.text_secondary
        };
        ui.horizontal_wrapped(|ui| {
            ui.label("Video acceleration:");
            ui.label(
                RichText::new(self.graphics_accel.video_accel_label())
                    .strong()
                    .color(video_col),
            );
        });

        ui.separator();
        ui.label(RichText::new("Media & DRM").strong());
        let drm = self.cached_drm_status.get_or_insert_with(|| {
            let configured = engine.profile.widevine_cdm_path();
            if self.drm_cdm_path_input.is_empty()
                && let Some(ref p) = configured
            {
                self.drm_cdm_path_input = p.clone();
            }
            crate::drm::detect_drm_status(configured.as_deref())
        });
        ui.label(format!("Media backend: {}", drm.media_backend_label()));
        ui.label(format!(
            "W3C EME ClearKey (org.w3.clearkey): {}",
            if drm.eme_clearkey_enabled {
                "Enabled"
            } else {
                "Disabled"
            }
        ));
        ui.label(format!(
            "W3C MSE (MediaSource): {}",
            if drm.mse_supported {
                "Supported"
            } else {
                "Not yet supported"
            }
        ));
        let wv_col = match drm.widevine_state {
            crate::drm::WidevineCdmState::DetectedInactive => colors.warning,
            crate::drm::WidevineCdmState::ConfiguredMissing => colors.danger,
            crate::drm::WidevineCdmState::NotConfigured => colors.text_secondary,
        };
        ui.horizontal_wrapped(|ui| {
            ui.label("Widevine CDM (com.widevine.alpha):");
            ui.label(RichText::new(drm.widevine_badge()).strong().color(wv_col));
        });
        ui.label(
            RichText::new(&drm.widevine_status)
                .small()
                .color(colors.text_muted),
        );

        ui.add_space(4.0);
        ui.label(
            RichText::new(format!(
                "User-supplied Widevine CDM path (or set {}):",
                crate::drm::WIDEVINE_CDM_PATH_ENV
            ))
            .small(),
        );
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.drm_cdm_path_input)
                    .hint_text("/path/to/libwidevinecdm.so")
                    .desired_width(160.0),
            );
            if ui
                .add_enabled(!self.file_dialog_busy, Button::new("Browse…"))
                .on_hover_text("Select Widevine CDM library file")
                .clicked()
            {
                *file_dialog_out = Some(FileDialogRequest::pick_widevine_cdm());
            }
            if ui.button("Save").clicked() {
                engine
                    .profile
                    .set_widevine_cdm_path(Some(&self.drm_cdm_path_input));
                let updated = crate::drm::detect_drm_status(
                    engine.profile.widevine_cdm_path().as_deref(),
                );
                self.drm_status_msg = Some(format!("Widevine status: {}", updated.widevine_badge()));
                self.cached_drm_status = Some(updated);
            }
            if ui.button("Clear").clicked() {
                self.drm_cdm_path_input.clear();
                engine.profile.set_widevine_cdm_path(None);
                let updated = crate::drm::detect_drm_status(None);
                self.drm_status_msg = Some("Cleared configured Widevine CDM path.".to_string());
                self.cached_drm_status = Some(updated);
            }
        });
        if let Some(ref msg) = self.drm_status_msg {
            ui.label(RichText::new(msg).small().color(colors.text_secondary));
        }

        ui.separator();
        ui.label(RichText::new("Auto-Updater (GitHub Releases)").strong());
        ui.label(&self.update_status);

        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.updater_busy, Button::new("Check for Updates"))
                .clicked()
            {
                self.start_update_check();
            }
            if let Some(info) = self.available_update.clone()
                && ui
                    .add_enabled(!self.updater_busy, Button::new("Download & Install Update"))
                    .clicked()
            {
                self.start_update_install(info);
            }
        });

        if let Some(ref info) = self.available_update {
            ui.group(|ui| {
                ui.strong(format!("Release {}", info.tag_name));
                if let Some(ref notes) = info.release_notes {
                    ui.label(RichText::new(truncate_text(notes, 400)).small());
                }
            });
        }

        ui.separator();
        ui.label(RichText::new("Servo Engine Diagnostics").strong());
        if ui.button("Collect Servo Memory Report").clicked() {
            engine.request_memory_report();
        }
        if let Some(report) = engine.latest_memory_report() {
            ui.add_space(4.0);
            ui.label(RichText::new(report).monospace().small());
        }
    }

    fn start_update_check(&mut self) {
        self.updater_busy = true;
        self.update_status = "Checking jackie1218/Astralis releases...".to_string();
        let (tx, rx) = unbounded();
        self.updater_rx = Some(rx);
        std::thread::spawn(move || {
            let res = semver::Version::parse(crate::VERSION)
                .map_err(|e| e.to_string())
                .and_then(|ver| {
                    AutoUpdater::new(UpdateConfig::for_astralis(ver))
                        .map_err(|e| e.to_string())?
                        .check_for_update_blocking()
                        .map_err(|e| e.to_string())
                });
            let _ = tx.send(UpdaterMessage::Checked(res));
        });
    }

    fn start_update_install(&mut self, info: UpdateInfo) {
        self.updater_busy = true;
        self.update_status = format!("Downloading & verifying {}...", info.tag_name);
        let (tx, rx) = unbounded();
        self.updater_rx = Some(rx);
        std::thread::spawn(move || {
            let res = (|| -> std::result::Result<String, String> {
                let ver = semver::Version::parse(crate::VERSION).map_err(|e| e.to_string())?;
                let updater =
                    AutoUpdater::new(UpdateConfig::for_astralis(ver)).map_err(|e| e.to_string())?;
                let staging = tempfile::TempDir::new().map_err(|e| e.to_string())?;
                let verified = updater
                    .download_and_verify_blocking(&info, staging.path())
                    .map_err(|e| e.to_string())?;
                let exe = current_update_target_path().map_err(|e| e.to_string())?;
                let applied = apply_update(&verified, &exe).map_err(|e| e.to_string())?;
                Ok(format!(
                    "Updated to v{} at {}. Restart Astralis to apply.",
                    applied.version,
                    applied.target_exe.display()
                ))
            })();
            let _ = tx.send(UpdaterMessage::Installed(res));
        });
    }

    fn poll_updater_channel(&mut self) {
        let msg = self
            .updater_rx
            .as_ref()
            .and_then(|rx| rx.try_recv().ok());
        if let Some(msg) = msg {
            self.updater_busy = false;
            self.updater_rx = None;
            match msg {
                UpdaterMessage::Checked(Ok(UpdateCheckResult::UpToDate {
                    current_version,
                    latest_version,
                })) => {
                    self.available_update = None;
                    self.update_status = format!(
                        "Up to date (current v{current_version}, latest v{latest_version})."
                    );
                }
                UpdaterMessage::Checked(Ok(UpdateCheckResult::UpdateAvailable(info))) => {
                    self.update_status =
                        format!("Update available: {} ({})", info.tag_name, info.asset.name);
                    self.available_update = Some(*info);
                }
                UpdaterMessage::Checked(Err(err)) => {
                    self.update_status = format!("Update check failed: {err}");
                }
                UpdaterMessage::Installed(Ok(summary)) => {
                    self.available_update = None;
                    self.update_status = summary;
                }
                UpdaterMessage::Installed(Err(err)) => {
                    self.update_status = format!("Update install failed: {err}");
                }
            }
        }
    }

    fn render_active_dialogs(&mut self, ctx: &egui::Context, engine: &Rc<BrowserEngine>) {
        let Some(active_id) = engine.shared.active_tab_id.get() else {
            return;
        };

        let mut action: Option<(WebViewId, bool, Option<String>)> = None;
        {
            let mut map = engine.shared.embedder_controls.borrow_mut();
            if let Some(controls) = map.get_mut(&active_id)
                && let Some(EmbedderControl::SimpleDialog(dialog)) = controls.last_mut()
            {
                match dialog {
                    SimpleDialog::Alert(alert) => {
                        Modal::new(Id::unique("astralis_alert_modal")).show(ctx, |ui| {
                            ui.heading("Page Alert");
                            ui.label(alert.message());
                            if ui.button("OK").clicked()
                                || ui.input(|i| i.key_pressed(Key::Escape) || i.key_pressed(Key::Enter))
                            {
                                action = Some((active_id, true, None));
                            }
                        });
                    }
                    SimpleDialog::Confirm(confirm) => {
                        Modal::new(Id::unique("astralis_confirm_modal")).show(ctx, |ui| {
                            ui.heading("Confirm");
                            ui.label(confirm.message());
                            ui.horizontal(|ui| {
                                if ui.button("OK").clicked()
                                    || ui.input(|i| i.key_pressed(Key::Enter))
                                {
                                    action = Some((active_id, true, None));
                                }
                                if ui.button("Cancel").clicked()
                                    || ui.input(|i| i.key_pressed(Key::Escape))
                                {
                                    action = Some((active_id, false, None));
                                }
                            });
                        });
                    }
                    SimpleDialog::Prompt(prompt) => {
                        let mut val = prompt.current_value().to_string();
                        Modal::new(Id::unique("astralis_prompt_modal")).show(ctx, |ui| {
                            ui.heading("Prompt");
                            ui.label(prompt.message());
                            if ui.text_edit_singleline(&mut val).changed() {
                                prompt.set_current_value(&val);
                            }
                            ui.horizontal(|ui| {
                                if ui.button("OK").clicked()
                                    || ui.input(|i| i.key_pressed(Key::Enter))
                                {
                                    action = Some((active_id, true, Some(val.clone())));
                                }
                                if ui.button("Cancel").clicked()
                                    || ui.input(|i| i.key_pressed(Key::Escape))
                                {
                                    action = Some((active_id, false, None));
                                }
                            });
                        });
                    }
                }
            }
        }

        if let Some((wv_id, accept, maybe_val)) = action {
            if let Some(val) = maybe_val {
                engine.set_newest_prompt_text(wv_id, &val);
            }
            let wd_action = if accept {
                servo::WebDriverUserPromptAction::Accept
            } else {
                servo::WebDriverUserPromptAction::Dismiss
            };
            let _ = engine.respond_to_active_simple_dialog(wv_id, wd_action);
        }
    }

    fn render_permission_prompts(&mut self, ctx: &egui::Context, engine: &Rc<BrowserEngine>) {
        let mut resolved: Option<bool> = None;
        {
            let pending = engine.shared.pending_permissions.borrow();
            if let Some(first) = pending.first() {
                Modal::new(Id::unique("astralis_permission_modal")).show(ctx, |ui| {
                    ui.heading("Permission Request");
                    ui.label(format!(
                        "{} wants to access {}.",
                        first.origin,
                        first.kind.display_name()
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("Allow").clicked() {
                            resolved = Some(true);
                        }
                        if ui.button("Deny").clicked() {
                            resolved = Some(false);
                        }
                    });
                });
            }
        }

        if let Some(allow) = resolved {
            let mut pending = engine.shared.pending_permissions.borrow_mut();
            if !pending.is_empty() {
                let mut prompt = pending.remove(0);
                let decision = if allow {
                    PermissionDecision::Allow
                } else {
                    PermissionDecision::Deny
                };
                let _ = engine.profile.permissions.set_decision(
                    &prompt.origin,
                    prompt.kind,
                    decision,
                    prompt.is_private,
                );
                if let Some(req) = prompt.request.take() {
                    if allow {
                        req.allow();
                    } else {
                        req.deny();
                    }
                }
            }
        }
    }

    fn render_delete_browsing_data_modal(
        &mut self,
        ctx: &egui::Context,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
    ) {
        let Some(mut state) = self.delete_data_modal.take() else {
            return;
        };

        let history_count = engine.profile.list_history().len();
        let cache_stats = engine.profile.cache.stats();
        let cookie_count = engine.profile.cookies.len();
        let private_tabs_count = engine
            .tabs_metadata()
            .iter()
            .filter(|t| t.is_private)
            .count();

        let mut keep_open = true;
        let mut confirm_delete = false;

        Modal::new(Id::unique("astralis_delete_browsing_data_modal")).show(ctx, |ui| {
            ui.set_min_width(360.0);
            ui.heading("Delete browsing data");
            ui.label(
                RichText::new("Select the local encrypted data you want to remove from this profile.")
                    .small()
                    .color(colors.text_secondary),
            );
            ui.add_space(8.0);

            ui.checkbox(
                &mut state.clear_history,
                format!("Browsing history ({history_count} entries)"),
            );
            ui.checkbox(
                &mut state.clear_cache,
                format!(
                    "Encrypted cache ({} entries, {:.1} KiB)",
                    cache_stats.entry_count,
                    cache_stats.total_encrypted_bytes as f64 / 1024.0
                ),
            );
            ui.checkbox(
                &mut state.clear_cookies,
                format!("Cookies and site data ({cookie_count} stored cookies)"),
            );
            ui.checkbox(
                &mut state.close_incognito_tabs,
                format!("Close Incognito tabs and purge private data ({private_tabs_count} open)"),
            );

            ui.add_space(10.0);
            let any_selected = state.clear_history
                || state.clear_cache
                || state.clear_cookies
                || state.close_incognito_tabs;

            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let delete_btn = Button::new(RichText::new("Delete data").color(Color32::WHITE))
                        .fill(colors.danger)
                        .corner_radius(CornerRadius::same(8));
                    if ui.add_enabled(any_selected, delete_btn).clicked() {
                        confirm_delete = true;
                        keep_open = false;
                    }
                    if ui
                        .add(Button::new("Cancel").corner_radius(CornerRadius::same(8)))
                        .clicked()
                        || ui.input(|i| i.key_pressed(Key::Escape))
                    {
                        keep_open = false;
                    }
                });
            });
        });

        if confirm_delete {
            let _ = engine.profile.clear_browsing_data(ClearBrowsingDataOptions {
                history: state.clear_history,
                cache: state.clear_cache,
                cookies: false, // Handled below via `engine.clear_all_cookies()` to also clear Servo's live jar.
            });
            if state.clear_cookies {
                engine.clear_all_cookies();
            }
            if state.close_incognito_tabs {
                engine.close_all_private_tabs();
                self.cache.invalidate_bookmarks();
            }
            if state.clear_history {
                self.hist_status_msg = Some("Cleared browsing history.".to_string());
            }
        }

        if keep_open {
            self.delete_data_modal = Some(state);
        }
    }
}

fn overflow_section_card_bg(colors: ChromeColors) -> Color32 {
    if colors.panel_bg == colors.tab_active_bg {
        colors.input_bg
    } else {
        colors.tab_active_bg.lerp_to_gamma(colors.panel_bg, 0.35)
    }
}

fn overflow_section_frame(colors: ChromeColors, inner_margin: egui::Margin) -> Frame {
    Frame::NONE
        .fill(overflow_section_card_bg(colors))
        .stroke(Stroke::new(0.75, colors.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(inner_margin)
}

#[allow(clippy::too_many_arguments)]
fn overflow_menu_row(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    right_hint: &str,
    show_chevron: bool,
    show_update_dot: bool,
    colors: ChromeColors,
) -> egui::Response {
    let width = ui.available_width().max(180.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 30.0), Sense::click());
    if response.hovered() || response.is_pointer_button_down_on() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), colors.tab_hover_bg);
    }

    let icon_color = match icon {
        Icon::CheckboxChecked => colors.accent,
        _ => colors.text_secondary,
    };
    icons::paint_icon(
        ui.painter(),
        pos2(rect.min.x + 15.0, rect.center().y),
        14.0,
        icon,
        icon_color,
    );
    ui.painter().text(
        pos2(rect.min.x + 32.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.0),
        colors.text_primary,
    );

    let mut right_cursor = rect.max.x - 10.0;
    if show_chevron {
        icons::paint_icon(
            ui.painter(),
            pos2(right_cursor, rect.center().y),
            10.5,
            Icon::ChevronRight,
            colors.text_muted,
        );
        right_cursor -= 12.0;
    }
    if show_update_dot {
        icons::paint_icon(
            ui.painter(),
            pos2(right_cursor - 2.0, rect.center().y),
            10.0,
            Icon::Dot,
            colors.accent,
        );
        right_cursor -= 12.0;
    }
    if !right_hint.is_empty() {
        ui.painter().text(
            pos2(right_cursor, rect.center().y),
            Align2::RIGHT_CENTER,
            right_hint,
            FontId::proportional(11.5),
            colors.text_muted,
        );
    }
    response
}

fn compact_icon_count_chip(
    ui: &mut Ui,
    icon: Icon,
    count_label: &str,
    color: Color32,
    hover_fill: Color32,
) -> egui::Response {
    let font_id = FontId::proportional(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(count_label.to_string(), font_id.clone(), color);
    let icon_size = 11.5;
    let pad_x = 5.0;
    let gap = 3.0;
    let width = pad_x + icon_size + gap + galley.size().x + pad_x;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::click());
    if response.hovered() || response.is_pointer_button_down_on() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(10), hover_fill);
    }
    icons::paint_icon(
        ui.painter(),
        pos2(rect.min.x + pad_x + icon_size * 0.5, rect.center().y),
        icon_size,
        icon,
        color,
    );
    ui.painter().text(
        pos2(rect.min.x + pad_x + icon_size + gap, rect.center().y),
        Align2::LEFT_CENTER,
        count_label,
        font_id,
        color,
    );
    response
}

fn bookmark_bar_item_button(
    ui: &mut Ui,
    icon: Icon,
    label: &str,
    colors: ChromeColors,
) -> egui::Response {
    let font_id = FontId::proportional(11.5);
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_id.clone(), colors.text_primary);
    let icon_size = 11.5;
    let pad_x = 6.0;
    let gap = 4.0;
    let width = pad_x + icon_size + gap + galley.size().x + pad_x;
    let height = 22.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let bg = if response.hovered() || response.is_pointer_button_down_on() {
        colors.tab_hover_bg
    } else {
        colors.panel_bg
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(5),
        bg,
        Stroke::new(0.5, colors.border),
        StrokeKind::Inside,
    );
    let icon_col = match icon {
        Icon::Sparkle => colors.accent,
        Icon::Lock => colors.success,
        _ => colors.text_secondary,
    };
    icons::paint_icon(
        ui.painter(),
        pos2(rect.min.x + pad_x + icon_size * 0.5, rect.center().y),
        icon_size,
        icon,
        icon_col,
    );
    ui.painter().text(
        pos2(rect.min.x + pad_x + icon_size + gap, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font_id,
        colors.text_primary,
    );
    response
}

fn overflow_quick_action_card(
    ui: &mut Ui,
    width: f32,
    icon_kind: QuickActionIcon,
    label: &str,
    colors: ChromeColors,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 54.0), Sense::click());
    let fill = if response.is_pointer_button_down_on() {
        colors.tab_active_bg
    } else if response.hovered() {
        colors.tab_hover_bg
    } else {
        Color32::TRANSPARENT
    };
    let stroke_col = if response.hovered() {
        colors.accent
    } else {
        colors.accent.lerp_to_gamma(colors.border, 0.5)
    };
    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(10),
        fill,
        Stroke::new(1.0, stroke_col),
        StrokeKind::Inside,
    );

    let icon_center = pos2(rect.center().x, rect.min.y + 20.0);
    let (icon, icon_color) = match icon_kind {
        QuickActionIcon::NewTab => (Icon::NewTab, colors.text_primary),
        QuickActionIcon::NewWindow => (Icon::NewWindow, colors.text_primary),
        QuickActionIcon::Incognito => (Icon::Shield, colors.incognito_accent),
    };
    icons::paint_icon(painter, icon_center, 18.0, icon, icon_color);

    painter.text(
        pos2(rect.center().x, rect.max.y - 14.0),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(12.0),
        colors.text_primary,
    );
    response
}

#[derive(Debug, Clone, Copy)]
enum QuickActionIcon {
    NewTab,
    NewWindow,
    Incognito,
}

fn paint_profile_avatar(painter: &egui::Painter, center: egui::Pos2, name: &str, fill: Color32) {
    painter.circle_filled(center, 14.0, fill);
    let ch = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .unwrap_or('A')
        .to_ascii_uppercase();
    painter.text(
        center,
        Align2::CENTER_CENTER,
        ch.to_string(),
        FontId::proportional(14.0),
        Color32::WHITE,
    );
}

#[cfg(target_os = "macos")]
fn platform_shortcut(key: &str, shift: bool) -> String {
    if shift {
        format!("Cmd+Shift+{key}")
    } else {
        format!("Cmd+{key}")
    }
}

#[cfg(not(target_os = "macos"))]
fn platform_shortcut(key: &str, shift: bool) -> String {
    if shift {
        format!("Ctrl+Shift+{key}")
    } else {
        format!("Ctrl+{key}")
    }
}

fn truncate_text(input: &str, max_chars: usize) -> String {
    if input.chars().count() > max_chars {
        let s: String = input.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{s}…")
    } else {
        input.to_string()
    }
}

fn bookmark_favicon_icon(url: &str) -> Icon {
    if url.starts_with("astralis://") {
        Icon::Sparkle
    } else if url.starts_with("https://") {
        Icon::Lock
    } else if url.starts_with("file://") {
        Icon::PageSource
    } else {
        Icon::Globe
    }
}

const MAX_SAVE_IMAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IMAGE_REDIRECTS: usize = 5;

fn spawn_save_image_download(
    url: Url,
    dest_path: PathBuf,
    tx: Sender<(PathBuf, Result<usize, String>)>,
    waker: Option<Box<dyn EventLoopWaker>>,
) {
    let _ = std::thread::Builder::new()
        .name("astralis-save-image".to_string())
        .spawn(move || {
            let outcome = fetch_image_url_to_path(&url, &dest_path);
            let _ = tx.send((dest_path, outcome));
            if let Some(w) = waker {
                w.wake();
            }
        });
}

fn fetch_image_url_to_path(initial_url: &Url, dest_path: &std::path::Path) -> Result<usize, String> {
    crate::init_crypto();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to initialize download runtime: {e}"))?;

    rt.block_on(async move {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let builder = match hyper_rustls::HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(provider.clone())
        {
            Ok(b) => b,
            Err(_) => hyper_rustls::HttpsConnectorBuilder::new()
                .with_provider_and_webpki_roots(provider)
                .map_err(|e| format!("TLS configuration failed: {e}"))?,
        };
        let https = builder
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let client = Client::builder(TokioExecutor::new()).build::<_, Empty<Bytes>>(https);

        let mut current = initial_url.clone();
        for _ in 0..=MAX_IMAGE_REDIRECTS {
            let uri: http::Uri = current
                .as_str()
                .parse()
                .map_err(|e| format!("Invalid image URL: {e}"))?;
            let req = http::Request::builder()
                .method(http::Method::GET)
                .uri(uri)
                .header(http::header::USER_AGENT, format!("Astralis/{}", crate::VERSION))
                .body(Empty::<Bytes>::new())
                .map_err(|e| format!("Failed to build request: {e}"))?;

            let resp = tokio::time::timeout(Duration::from_secs(20), client.request(req))
                .await
                .map_err(|_| "Image download timed out.".to_string())?
                .map_err(|e| format!("Download request failed: {e}"))?;

            let status = resp.status();
            if status.is_redirection()
                && let Some(loc) = resp.headers().get(http::header::LOCATION)
                && let Ok(loc_str) = loc.to_str()
                && let Ok(next_url) = current.join(loc_str)
                && matches!(next_url.scheme(), "http" | "https")
            {
                current = next_url;
                continue;
            }

            if !status.is_success() {
                return Err(format!("Server returned HTTP {}.", status.as_u16()));
            }

            let mut body = resp.into_body();
            let mut buf = Vec::new();
            while let Some(frame_res) =
                tokio::time::timeout(Duration::from_secs(20), body.frame())
                    .await
                    .map_err(|_| "Timed out while reading image response.".to_string())?
            {
                let frame = frame_res.map_err(|e| format!("Failed reading image stream: {e}"))?;
                if let Some(chunk) = frame.data_ref() {
                    if buf.len().saturating_add(chunk.len()) > MAX_SAVE_IMAGE_BYTES {
                        return Err("Image exceeds the 64 MiB download limit.".to_string());
                    }
                    buf.extend_from_slice(chunk);
                }
            }

            fs::write(dest_path, &buf).map_err(|e| format!("Failed to write file: {e}"))?;
            return Ok(buf.len());
        }

        Err("Too many HTTP redirects while downloading image.".to_string())
    })
}

fn format_unix_timestamp(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|dt| {
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                dt.year(),
                u8::from(dt.month()),
                dt.day(),
                dt.hour(),
                dt.minute()
            )
        })
        .unwrap_or_else(|_| "Unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_metadata_cache_bookmarks_vault_and_theme_invalidation() {
        let profile = BrowserProfile::new_ephemeral().expect("ephemeral profile");
        let mut cache = ChromeMetadataCache::new(&profile);

        // 1. Theme visuals & colors cache updates only when theme ID or incognito state changes.
        let ctx = egui::Context::default();
        let dark_normal = cache.sync_theme(&ctx, &profile, false);
        assert_eq!(
            cache.applied_visuals_key,
            Some(("astralis-dark".to_string(), false))
        );
        assert!(!cache.theme_dirty);
        // Repeated call with same theme/incognito hits cache and returns identical colors.
        assert_eq!(cache.sync_theme(&ctx, &profile, false), dark_normal);

        // Switching incognito flag refreshes visuals and colors.
        let dark_incognito = cache.sync_theme(&ctx, &profile, true);
        assert_eq!(
            cache.applied_visuals_key,
            Some(("astralis-dark".to_string(), true))
        );
        assert_ne!(dark_incognito, dark_normal);

        // Switching active theme refreshes visuals and colors.
        profile
            .set_active_theme("astralis-light")
            .expect("activate light theme");
        let light_normal = cache.sync_theme(&ctx, &profile, false);
        assert_eq!(
            cache.applied_visuals_key,
            Some(("astralis-light".to_string(), false))
        );
        assert_ne!(light_normal, dark_normal);

        // 2. Bookmarks cache reflects mutations once invalidated.
        let target_url = "https://example.org/app";
        assert!(!cache.is_url_bookmarked(&profile, target_url));
        assert!(cache.cached_pinned_bookmarks.is_empty());

        let added = profile
            .add_bookmark_in_folder(
                "Example".to_string(),
                target_url.to_string(),
                "Work".to_string(),
                true,
            )
            .expect("add bookmark");
        cache.invalidate_bookmarks();
        assert!(cache.is_url_bookmarked(&profile, target_url));
        assert_eq!(cache.cached_pinned_bookmarks.len(), 1);
        assert!(cache.cached_bookmark_folders.iter().any(|f| f == "Work"));

        profile
            .remove_bookmark_by_id(&added.id)
            .expect("remove bookmark");
        cache.invalidate_bookmarks();
        assert!(!cache.is_url_bookmarked(&profile, target_url));
        assert!(cache.cached_pinned_bookmarks.is_empty());

        // 3. Vault match count caches per URL and updates on URL switch or invalidation.
        let url_a = Url::parse("https://login.example.com/signin").expect("valid url");
        let url_b = Url::parse("https://other.example.net/").expect("valid url");
        assert_eq!(cache.vault_match_count(&profile, Some(&url_a)), 0);
        assert!(!cache.vault_dirty);

        let entry_id = profile.vault.write().add_password(PasswordEntry {
            id: String::new(),
            title: "Example".to_string(),
            origin: astralis_vault::normalize_origin(&url_a),
            url: url_a.to_string(),
            username: "alice".to_string(),
            password: "secret".to_string(),
            totp_secret: None,
            notes: String::new(),
            tags: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        });
        cache.invalidate_vault();
        assert_eq!(cache.vault_match_count(&profile, Some(&url_a)), 1);
        assert_eq!(cache.vault_match_count(&profile, Some(&url_b)), 0);

        profile.vault.write().delete_password(&entry_id);
        cache.invalidate_vault();
        assert_eq!(cache.vault_match_count(&profile, Some(&url_a)), 0);
        assert_eq!(cache.vault_match_count(&profile, None), 0);

        // 4. Extensions cache initializes cleanly and supports invalidation.
        assert_eq!(cache.enabled_extension_count(&profile), 0);
        assert!(!cache.extensions_dirty);
        cache.invalidate_extensions();
        assert!(cache.extensions_dirty);
        assert_eq!(cache.enabled_extension_count(&profile), 0);
        assert!(!cache.extensions_dirty);
    }

    #[test]
    fn bookmarks_bar_defaults_hidden_and_modal_state_tracks_delete_browsing_data() {
        let profile = BrowserProfile::new_ephemeral().expect("ephemeral profile");
        profile
            .add_bookmark("Rust".into(), "https://rust-lang.org/".into())
            .expect("add bookmark");

        let url = Url::parse("astralis://newtab").expect("valid url");
        let mut chrome = BrowserChrome::new(&url, &profile);
        // Clean top chrome keeps the Bookmarks Bar hidden by default until explicitly enabled.
        assert!(!chrome.bookmarks_bar_visible);
        assert!(!chrome.has_modal_open());

        chrome.toggle_bookmarks_bar(&profile);
        assert!(chrome.bookmarks_bar_visible);
        assert_eq!(profile.bookmarks_bar_visible(), Some(true));

        chrome.open_delete_browsing_data_modal();
        assert!(chrome.has_modal_open());
        assert_eq!(
            ChromeWindowActions::default(),
            ChromeWindowActions {
                toggle_fullscreen: false,
                open_new_window: false,
                focus_webview: false,
                file_dialog: None,
            }
        );
    }

    #[test]
    fn file_dialog_results_handle_csv_avault_json_bookmarks_and_unavailable() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let profile = BrowserProfile::open_at(
            tmp.path().join("chrome_fd_prof"),
            tmp.path().join("chrome_fd_cfg"),
        )
        .expect("persistent profile");
        let url = Url::parse("astralis://newtab").expect("valid url");
        let mut chrome = BrowserChrome::new(&url, &profile);

        // 1. Import Chrome CSV via FileDialogKind::ImportPasswords
        let csv_in = tmp.path().join("chrome_passwords.csv");
        fs::write(
            &csv_in,
            "name,url,username,password,note\nGitHub,https://github.com/login,octocat,s3cr3t!,work account\n",
        )
        .unwrap();
        chrome.file_dialog_busy = true;
        let eff = chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ImportPasswords,
                outcome: FileDialogOutcome::Selected(csv_in),
            },
            &profile,
        );
        assert!(!chrome.file_dialog_busy);
        assert!(eff.reload_internal_pages);
        assert_eq!(profile.vault.read().passwords().len(), 1);
        assert_eq!(profile.vault.read().passwords()[0].password, "s3cr3t!");
        assert!(chrome.pw_status_msg.as_deref().is_some_and(|s| s.contains("1 imported")));

        // 2. Export Chrome CSV via FileDialogKind::ExportPasswordsCsv
        let csv_out = tmp.path().join("exported.csv");
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ExportPasswordsCsv,
                outcome: FileDialogOutcome::Selected(csv_out.clone()),
            },
            &profile,
        );
        let exported_csv = fs::read_to_string(&csv_out).unwrap();
        assert!(exported_csv.contains("name,url,username,password,note"));
        assert!(exported_csv.contains("octocat"));
        assert!(exported_csv.contains("s3cr3t!"));

        // 3. Export encrypted .avault (with default profile key so re-import works seamlessly)
        let avault_out = tmp.path().join("backup.avault");
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ExportVaultAvault,
                outcome: FileDialogOutcome::Selected(avault_out.clone()),
            },
            &profile,
        );
        assert!(avault_out.is_file());
        let avault_raw = fs::read_to_string(&avault_out).unwrap();
        assert!(avault_raw.contains("AVAULT1"));
        assert!(!avault_raw.contains("s3cr3t!"));

        // Re-import `.avault` into same profile using profile key fallback (Overwrite updates existing).
        chrome.pw_conflict_policy = ImportConflictPolicy::Overwrite;
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ImportPasswords,
                outcome: FileDialogOutcome::Selected(avault_out),
            },
            &profile,
        );
        assert!(chrome.pw_status_msg.as_deref().is_some_and(|s| s.contains("1 updated")));

        // 4. Export canonical Vault JSON
        let json_out = tmp.path().join("vault.json");
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ExportVaultJson,
                outcome: FileDialogOutcome::Selected(json_out.clone()),
            },
            &profile,
        );
        let json_text = fs::read_to_string(&json_out).unwrap();
        assert!(json_text.contains("schema_version"));
        assert!(json_text.contains("octocat"));

        // 5. Bookmarks HTML export & re-import
        profile
            .add_bookmark("Servo".into(), "https://servo.org/".into())
            .unwrap();
        let bm_out = tmp.path().join("bookmarks.html");
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ExportBookmarksHtml,
                outcome: FileDialogOutcome::Selected(bm_out.clone()),
            },
            &profile,
        );
        assert!(fs::read_to_string(&bm_out).unwrap().contains("https://servo.org/"));

        profile.remove_bookmark_by_url("https://servo.org/").unwrap();
        assert!(profile.list_bookmarks().is_empty());
        let bm_eff = chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ImportBookmarksHtml,
                outcome: FileDialogOutcome::Selected(bm_out),
            },
            &profile,
        );
        assert!(bm_eff.reload_internal_pages);
        assert!(profile.is_bookmarked("https://servo.org/"));

        // 6. Unavailable native dialog auto-expands manual path fallback and clears busy flag
        chrome.file_dialog_busy = true;
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ImportPasswords,
                outcome: FileDialogOutcome::Unavailable("no portal".into()),
            },
            &profile,
        );
        assert!(!chrome.file_dialog_busy);
        assert!(chrome.show_manual_pw_paths);
        assert_eq!(chrome.pw_status_msg.as_deref(), Some("no portal"));

        chrome.file_dialog_busy = true;
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::ImportBookmarksHtml,
                outcome: FileDialogOutcome::Unavailable("no bm portal".into()),
            },
            &profile,
        );
        assert!(!chrome.file_dialog_busy);
        assert!(chrome.show_manual_bm_paths);
        assert_eq!(chrome.bm_status_msg.as_deref(), Some("no bm portal"));
    }

    #[test]
    fn save_file_dialogs_and_new_modal_states_work() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let profile = BrowserProfile::new_ephemeral().expect("ephemeral profile");
        let url = Url::parse("https://example.org/").expect("valid url");
        let mut chrome = BrowserChrome::new(&url, &profile);

        assert!(!chrome.has_modal_open());
        chrome.cert_viewer_modal = Some(CertViewerModalState::new(
            "example.org".into(),
            443,
            url.as_str().into(),
            None,
        ));
        assert!(chrome.has_modal_open());
        chrome.cert_viewer_modal = None;

        chrome.qr_modal = Some(QrCodeModalState::new(url.as_str().into()));
        assert!(chrome.has_modal_open());
        chrome.qr_modal = None;

        chrome.share_modal = Some(ShareModalState::new("Example".into(), url.as_str().into()));
        assert!(chrome.has_modal_open());
        chrome.share_modal = None;

        chrome.print_modal = Some(PrintModalState::new(
            "Example".into(),
            Some(url.as_str().into()),
        ));
        assert!(chrome.has_modal_open());
        chrome.print_modal = None;
        assert!(!chrome.has_modal_open());

        // SavePageAs writes pending HTML
        let page_out = tmp.path().join("saved.html");
        chrome.pending_save_html = Some("<html><body>Hi</body></html>".into());
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::SavePageAs,
                outcome: FileDialogOutcome::Selected(page_out.clone()),
            },
            &profile,
        );
        assert_eq!(fs::read_to_string(&page_out).unwrap(), "<html><body>Hi</body></html>");

        // SavePdf writes pending PDF bytes
        let pdf_out = tmp.path().join("saved.pdf");
        chrome.pending_save_pdf = Some(b"%PDF-1.4\n".to_vec());
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::SavePdf,
                outcome: FileDialogOutcome::Selected(pdf_out.clone()),
            },
            &profile,
        );
        assert_eq!(fs::read(&pdf_out).unwrap(), b"%PDF-1.4\n");

        // SaveQrPng writes pending PNG bytes
        let qr_out = tmp.path().join("qr.png");
        chrome.pending_save_qr_png = Some(vec![0x89, b'P', b'N', b'G']);
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::SaveQrPng,
                outcome: FileDialogOutcome::Selected(qr_out.clone()),
            },
            &profile,
        );
        assert_eq!(fs::read(&qr_out).unwrap(), vec![0x89, b'P', b'N', b'G']);

        // SaveImageAs decodes data: URLs directly to disk
        let img_out = tmp.path().join("img.bin");
        chrome.pending_save_image_url =
            Some(Url::parse("data:image/png;base64,SGVsbG8=").unwrap());
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::SaveImageAs,
                outcome: FileDialogOutcome::Selected(img_out.clone()),
            },
            &profile,
        );
        assert_eq!(fs::read(&img_out).unwrap(), b"Hello");
    }

    #[test]
    fn save_download_staging_queue_and_cancel_work() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let profile = BrowserProfile::new_ephemeral().expect("ephemeral profile");
        let url = Url::parse("https://browserbench.org/Speedometer3.1/").expect("valid url");
        let mut chrome = BrowserChrome::new(&url, &profile);

        // Enqueue two sequential raw JSON/CSV downloads.
        let json_payload = br#"{"score":42.5}"#.to_vec();
        chrome.enqueue_raw_save_download("speedometer-3-2026-12-29T06-20-00.123Z.json".into(), json_payload.clone());
        chrome.enqueue_raw_save_download("results.csv".into(), b"suite,score\nTodoMVC,10\n".to_vec());

        // First dialog pops the JSON download.
        let req1 = chrome.pop_next_download_dialog().expect("first download dialog");
        assert_eq!(req1.kind, FileDialogKind::SaveDownload);
        assert_eq!(
            req1.default_file_name.as_deref(),
            Some("speedometer-3-2026-12-29T06-20-00.123Z.json")
        );
        // While first dialog is open, pop_next_download_dialog returns None.
        assert!(chrome.pop_next_download_dialog().is_none());

        let json_out = tmp.path().join("speedometer.json");
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::SaveDownload,
                outcome: FileDialogOutcome::Selected(json_out.clone()),
            },
            &profile,
        );
        assert_eq!(fs::read(&json_out).unwrap(), json_payload);
        assert!(chrome.dialog_download_id.is_none());

        // Second dialog pops the CSV download; cancelling drops it cleanly.
        let req2 = chrome.pop_next_download_dialog().expect("second download dialog");
        assert_eq!(req2.default_file_name.as_deref(), Some("results.csv"));
        chrome.apply_file_dialog_result(
            FileDialogResult {
                kind: FileDialogKind::SaveDownload,
                outcome: FileDialogOutcome::Cancelled,
            },
            &profile,
        );
        assert!(chrome.active_downloads.is_empty());
        assert!(chrome.pop_next_download_dialog().is_none());
    }
}
