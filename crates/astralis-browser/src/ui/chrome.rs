//! Themeable `egui 0.38` browser chrome for Astralis.
//!
//! Renders:
//! - Tab strip (normal & purple-shield incognito tabs, loading indicators, tab context menu, `+` & `+ Private`)
//! - Navigation toolbar (Back, Forward, Reload/Stop, Home, Security/TLS + tracker badge, Omnibox,
//!   Star bookmark button, Zoom indicator, Bookmarks, History, Vault/Passwords, Extensions, Themes,
//!   DevTools, Settings)
//! - Toggleable Bookmarks Bar (`Ctrl/Cmd+Shift+B`) with pinned bookmarks, middle-click / `+` new tab,
//!   and right-click context menus
//! - Inline Find-in-Page bar (`Ctrl/Cmd+F`) with live match counter & highlight stepping
//! - Collapsible right side-drawer with 7 interactive tabs (Bookmarks, History, Passwords,
//!   Extensions, Themes, Security, Updates & System)
//! - Dockable & resizable Chrome DevTools-style Developer Toolset (`F12` / `Ctrl/Cmd+Shift+I`)
//! - Modal dialogs for Bookmark Quick-Edit, web `alert()` / `confirm()` / `prompt()`, and permission prompts
//! - Servo WebView FBO blit callback on `LayerId::background()`

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use astralis_extensions::InstalledExtensionSummary;
use astralis_security::{HttpsMode, PermissionDecision, SecurityBadge};
use astralis_theme::ChromeColors;
use astralis_updater::{
    AutoUpdater, UpdateCheckResult, UpdateConfig, UpdateInfo, apply_update,
    current_update_target_path,
};
use astralis_vault::{ImportOptions, PasswordEntry, PasswordGenOptions, Vault};
use crossbeam_channel::{Receiver, Sender, unbounded};
use dpi::PhysicalSize;
use egui::text::{CCursor, CCursorRange};
use egui::text_edit::TextEditState;
use egui::{
    Align, Button, CornerRadius, Frame, Id, Key, Label, LayerId, Layout, Modal, Order,
    PaintCallback, Panel, RichText, ScrollArea, Stroke, TextEdit, Ui, Vec2,
};
use egui_glow::CallbackFn;
use euclid::{Point2D, Rect, Scale, Size2D};
use servo::{
    DeviceIndependentPixel, DevicePixel, EmbedderControl, LoadStatus, OffscreenRenderingContext,
    SimpleDialog, WebViewId,
};
use url::Url;

use crate::engine::{BrowserEngine, TabMetadata};
use crate::profile::{
    BookmarkEntry, BrowserProfile, DEFAULT_BOOKMARK_FOLDER, normalize_bookmark_url,
};
use crate::ui::devtools::{
    DevToolsPanel, FindMatchResult, build_find_clear_script, build_find_in_page_script,
    build_find_step_script, build_page_source_script, parse_find_result, parse_page_source_result,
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

/// Asynchronous updater background task message.
enum UpdaterMessage {
    Checked(std::result::Result<UpdateCheckResult, String>),
    Installed(std::result::Result<String, String>),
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
    last_painted_webview_id: Option<WebViewId>,
    cache: ChromeMetadataCache,

    // --- Bookmarks Bar & Quick-Edit Popover State ---
    pub bookmarks_bar_visible: bool,
    bookmark_editor: Option<BookmarkEditorState>,

    // --- Find-in-Page Bar State ---
    pub find_open: bool,
    pub find_focus_requested: bool,
    find_query: String,
    find_last_sent_query: String,
    find_case_sensitive: bool,
    find_result: FindMatchResult,
    find_tx: Sender<FindMatchResult>,
    find_rx: Receiver<FindMatchResult>,

    // --- View Source Async Channel ---
    view_source_tx: Sender<(String, String, bool)>,
    view_source_rx: Receiver<(String, String, bool)>,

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
    pw_import_path: String,
    pw_export_path: String,
    pw_status_msg: Option<String>,

    // --- Extensions Drawer State ---
    ext_load_path: String,
    ext_status_msg: Option<String>,

    // --- Themes Drawer State ---
    theme_status_msg: Option<String>,

    // --- Updates & System Drawer State ---
    update_status: String,
    available_update: Option<UpdateInfo>,
    updater_busy: bool,
    updater_rx: Option<Receiver<UpdaterMessage>>,
}

impl BrowserChrome {
    pub fn new(initial_url: &Url, profile: &BrowserProfile) -> Self {
        let (find_tx, find_rx) = unbounded();
        let (view_source_tx, view_source_rx) = unbounded();
        let cache = ChromeMetadataCache::new(profile);
        let bookmarks_bar_visible = profile
            .bookmarks_bar_visible()
            .unwrap_or(!cache.cached_bookmarks.is_empty());

        Self {
            omnibox_text: initial_url.to_string(),
            omnibox_dirty: false,
            focus_omnibox_requested: false,
            active_drawer: None,
            webview_rect: egui::Rect::NOTHING,
            last_painted_webview_id: None,
            cache,
            bookmarks_bar_visible,
            bookmark_editor: None,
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
            devtools: DevToolsPanel::new(),
            bm_search: String::new(),
            bm_selected_folder: String::new(),
            bm_new_title: String::new(),
            bm_new_url: String::new(),
            bm_new_folder: DEFAULT_BOOKMARK_FOLDER.to_string(),
            bm_new_pinned: true,
            bm_html_path: String::new(),
            bm_status_msg: None,
            hist_search: String::new(),
            hist_status_msg: None,
            pw_search: String::new(),
            pw_new_title: String::new(),
            pw_new_url: String::new(),
            pw_new_username: String::new(),
            pw_new_password: String::new(),
            pw_import_path: String::new(),
            pw_export_path: String::new(),
            pw_status_msg: None,
            ext_load_path: String::new(),
            ext_status_msg: None,
            theme_status_msg: None,
            update_status: format!("Astralis v{} installed.", crate::VERSION),
            available_update: None,
            updater_busy: false,
            updater_rx: None,
        }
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
            if engine.profile.bookmarks_bar_visible().is_none() {
                self.bookmarks_bar_visible = true;
            }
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

    /// Returns `true` when an Astralis chrome modal (such as the Bookmark editor) is currently open.
    pub fn has_modal_open(&self) -> bool {
        self.bookmark_editor.is_some()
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

    /// Renders all Astralis UI chrome, Bookmarks Bar, Find Bar, Side-Drawer, DevTools, dialogs,
    /// and queues the Servo FBO blit callback.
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
    ) {
        self.poll_updater_channel();
        while let Ok(res) = self.find_rx.try_recv() {
            self.find_result = res;
        }
        while let Ok((url, html, is_private)) = self.view_source_rx.try_recv() {
            let src_url = engine.store_view_source(url, html);
            self.omnibox_dirty = false;
            engine.create_tab(src_url, is_private);
        }

        let is_incognito = engine.is_active_tab_private();
        let colors = self
            .cache
            .sync_theme(ui.ctx(), &engine.profile, is_incognito);

        let tabs = engine.tabs_metadata();
        let active_meta = engine.active_tab_metadata();
        let is_doc_fullscreen = active_meta.as_ref().is_some_and(|m| m.is_fullscreen);
        self.sync_from_active_tab(active_meta.as_ref());

        // 1. Top Tab Strip + Navigation Toolbar + Bookmarks Bar + Find Bar (hidden during DOM fullscreen).
        if !is_doc_fullscreen {
            self.render_tab_strip(ui, engine, &tabs, active_meta.as_ref(), colors, is_incognito);
            self.render_toolbar(ui, engine, active_meta.as_ref(), colors, is_incognito);
            if self.bookmarks_bar_visible {
                self.render_bookmarks_bar(ui, engine, colors);
            }
            if self.find_open {
                self.render_find_bar(ui, engine, colors);
            }
        }

        // 2. Collapsible Right Side-Drawer (Bookmarks, History, Vault, Extensions, Themes, Security, System).
        if let Some(drawer_tab) = self.active_drawer {
            self.render_side_drawer(ui, engine, drawer_tab, active_meta.as_ref(), colors, is_incognito);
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
            ui.ctx().layer_painter(LayerId::background()).add(PaintCallback {
                rect: webview_rect,
                callback: Arc::new(CallbackFn::new(move |info, painter| {
                    let clip = info.viewport_in_pixels();
                    let rect_in_parent = Rect::new(
                        Point2D::new(clip.left_px, clip.from_bottom_px),
                        Size2D::new(clip.width_px, clip.height_px),
                    );
                    render_to_parent(painter.gl(), rect_in_parent);
                })),
            });
        }

        // 5. Status bar link-hover tooltip.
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

        // 6. Chrome & web content modals (Bookmark editor, alert/confirm/prompt, permissions).
        self.render_bookmark_editor_modal(ui.ctx(), engine);
        self.render_active_dialogs(ui.ctx(), engine);
        self.render_permission_prompts(ui.ctx(), engine);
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

        Panel::top("astralis_tabs").frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                if is_incognito {
                    ui.label(
                        RichText::new("🛡 INCOGNITO")
                            .strong()
                            .size(11.0)
                            .color(colors.incognito_accent),
                    );
                    ui.separator();
                }

                ScrollArea::horizontal()
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            for tab in tabs {
                                let is_active = Some(tab.id) == active_id;
                                let bg = if is_active {
                                    colors.tab_active_bg
                                } else {
                                    colors.tab_inactive_bg
                                };
                                let border_col = if tab.is_private {
                                    colors.incognito_accent
                                } else if is_active {
                                    colors.accent
                                } else {
                                    colors.border
                                };

                                Frame::NONE
                                    .fill(bg)
                                    .stroke(Stroke::new(1.0, border_col))
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(egui::Margin::symmetric(8, 3))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            let prefix = if tab.is_private {
                                                "🛡 "
                                            } else if matches!(
                                                tab.load_status,
                                                LoadStatus::Started | LoadStatus::HeadParsed
                                            ) {
                                                "◌ "
                                            } else {
                                                ""
                                            };
                                            let label =
                                                format!("{prefix}{}", truncate_text(&tab.title, 22));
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
                                                if ui.button("View Page Source (Ctrl/Cmd+U)").clicked() {
                                                    if !is_active {
                                                        engine.activate_tab(tab.id);
                                                    }
                                                    self.request_view_source(engine);
                                                    ui.close();
                                                }
                                                if ui.button("Bookmark Tab (Ctrl/Cmd+D)").clicked() {
                                                    if let Some(ref url) = tab.url {
                                                        let url_str = url.as_str().to_string();
                                                        if let Some(existing) =
                                                            engine.profile.find_bookmark_by_url(&url_str)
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
                                                        Button::new("Reopen Closed Tab (Ctrl/Cmd+Shift+T)"),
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
                                            let close = ui.add(
                                                Button::new(RichText::new("×").size(12.0))
                                                    .frame(false),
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

                            if ui
                                .button("+")
                                .on_hover_text("New Tab (Ctrl/Cmd+T)")
                                .clicked()
                            {
                                self.omnibox_dirty = false;
                                let url = Url::parse("astralis://newtab").expect("valid URL");
                                engine.create_tab(url, engine.profile.is_incognito);
                            }

                            if ui
                                .add(
                                    Button::new(
                                        RichText::new("+ Private").color(colors.incognito_accent),
                                    )
                                    .corner_radius(CornerRadius::same(5)),
                                )
                                .on_hover_text("New Private / Incognito Tab (Ctrl/Cmd+Shift+N)")
                                .clicked()
                            {
                                self.omnibox_dirty = false;
                                let url = Url::parse("astralis://incognito").expect("valid URL");
                                engine.create_tab(url, true);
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
    ) {
        let frame = Frame::default()
            .fill(colors.toolbar_bg)
            .inner_margin(egui::Margin::symmetric(8, 5));

        Panel::top("astralis_toolbar").frame(frame).show(ui, |ui| {
            ui.horizontal(|ui| {
                let can_back = active_meta.is_some_and(|m| m.can_go_back);
                let can_fwd = active_meta.is_some_and(|m| m.can_go_forward);
                let loading = active_meta.is_some_and(|m| {
                    matches!(m.load_status, LoadStatus::Started | LoadStatus::HeadParsed)
                });

                if ui
                    .add_enabled(can_back, Button::new("◀").min_size(Vec2::splat(24.0)))
                    .on_hover_text("Back")
                    .clicked()
                    && let Some(wv) = engine.active_webview()
                {
                    self.omnibox_dirty = false;
                    wv.go_back(1);
                }

                if ui
                    .add_enabled(can_fwd, Button::new("▶").min_size(Vec2::splat(24.0)))
                    .on_hover_text("Forward")
                    .clicked()
                    && let Some(wv) = engine.active_webview()
                {
                    self.omnibox_dirty = false;
                    wv.go_forward(1);
                }

                if loading {
                    if ui
                        .add(Button::new("✕").min_size(Vec2::splat(24.0)))
                        .on_hover_text("Stop")
                        .clicked()
                        && let Some(wv) = engine.active_webview()
                    {
                        wv.stop();
                    }
                } else if ui
                    .add(Button::new("↻").min_size(Vec2::splat(24.0)))
                    .on_hover_text("Reload (Ctrl/Cmd+R)")
                    .clicked()
                    && let Some(wv) = engine.active_webview()
                {
                    self.omnibox_dirty = false;
                    wv.reload();
                }

                // Home button
                if ui
                    .add(Button::new("⌂").min_size(Vec2::splat(24.0)))
                    .on_hover_text("Home (New Tab)")
                    .clicked()
                {
                    self.omnibox_dirty = false;
                    let home = if is_incognito {
                        Url::parse("astralis://incognito").expect("valid URL")
                    } else {
                        Url::parse("astralis://newtab").expect("valid URL")
                    };
                    engine.navigate_active(home);
                }

                // Security / TLS badge + blocked-tracker counter
                let (badge_text, badge_color, badge_tip) = match active_meta.map(|m| &m.security_badge)
                {
                    Some(SecurityBadge::SecureHttps) => ("🔒", colors.success, "Encrypted HTTPS connection"),
                    Some(SecurityBadge::LocalSecure) => ("🏠", colors.success, "Local secure context"),
                    Some(SecurityBadge::Internal) => ("✦", colors.accent, "Astralis internal page"),
                    Some(SecurityBadge::MixedContent) => ("⚠", colors.warning, "HTTPS page with mixed content"),
                    Some(SecurityBadge::InsecureHttp) => ("🔓", colors.warning, "Unencrypted HTTP connection"),
                    Some(SecurityBadge::Dangerous(reason)) => ("⛔", colors.danger, reason.as_str()),
                    None => ("✦", colors.text_muted, "No active page"),
                };
                let tab_blocked = active_meta.map(|m| m.blocked_count).unwrap_or(0);
                let sec_label = if tab_blocked > 0 {
                    format!("{badge_text} 🛡{tab_blocked}")
                } else {
                    badge_text.to_string()
                };
                if ui
                    .add(Button::new(RichText::new(sec_label).color(badge_color)))
                    .on_hover_text(badge_tip)
                    .clicked()
                {
                    self.toggle_drawer(DrawerTab::Security);
                }

                // Right-aligned toolbar action buttons + flexible omnibox in the center.
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    // Settings / System drawer button
                    let sys_active = self.active_drawer == Some(DrawerTab::System);
                    if ui
                        .selectable_label(sys_active, "⚙")
                        .on_hover_text("System & Updates (Ctrl/Cmd+,)")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::System);
                    }

                    // DevTools toggle button
                    if ui
                        .selectable_label(self.devtools.open, "🛠")
                        .on_hover_text("Developer Tools (F12 / Ctrl+Shift+I)")
                        .clicked()
                    {
                        self.devtools.toggle();
                    }

                    // Theme quick-switcher button
                    let theme_active = self.active_drawer == Some(DrawerTab::Themes);
                    if ui
                        .selectable_label(theme_active, "🎨")
                        .on_hover_text("Themes")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Themes);
                    }

                    // Extensions button + badge (served from cache)
                    let ext_count = self.cache.enabled_extension_count(&engine.profile);
                    let ext_label = if ext_count > 0 {
                        format!("🧩{ext_count}")
                    } else {
                        "🧩".to_string()
                    };
                    let ext_active = self.active_drawer == Some(DrawerTab::Extensions);
                    if ui
                        .selectable_label(ext_active, ext_label)
                        .on_hover_text("Extensions (Ctrl/Cmd+Shift+E)")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Extensions);
                    }

                    // Passwords & Passkeys button + matching credential count badge (served from cache)
                    let matching_pw_count = self
                        .cache
                        .vault_match_count(&engine.profile, active_meta.and_then(|m| m.url.as_ref()));
                    let pw_label = if matching_pw_count > 0 {
                        format!("🔑{matching_pw_count}")
                    } else {
                        "🔑".to_string()
                    };
                    let pw_active = self.active_drawer == Some(DrawerTab::Passwords);
                    if ui
                        .selectable_label(pw_active, pw_label)
                        .on_hover_text("Passwords & Passkeys (Ctrl/Cmd+Shift+P)")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Passwords);
                    }

                    // History drawer button
                    let hist_active = self.active_drawer == Some(DrawerTab::History);
                    if ui
                        .selectable_label(hist_active, "🕘")
                        .on_hover_text("History (Ctrl/Cmd+H)")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::History);
                    }

                    // Bookmarks drawer button
                    let bm_active = self.active_drawer == Some(DrawerTab::Bookmarks);
                    if ui
                        .selectable_label(bm_active, "⭐")
                        .on_hover_text("Bookmarks (Ctrl/Cmd+Shift+O · Bar: Ctrl/Cmd+Shift+B)")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Bookmarks);
                    }

                    // Zoom indicator (click resets to 100%)
                    let zoom = active_meta.map(|m| m.page_zoom).unwrap_or(1.0);
                    if (zoom - 1.0).abs() > 0.01
                        && ui
                            .button(format!("{}%", (zoom * 100.0).round() as i32))
                            .on_hover_text("Reset zoom (Ctrl/Cmd+0)")
                            .clicked()
                    {
                        engine.set_active_zoom(1.0);
                    }

                    // Omnibox Star Button (`★` accent when bookmarked, `☆` muted when not; served from cache)
                    let active_url_str = active_meta
                        .and_then(|m| m.url.as_ref())
                        .map(|u| u.as_str())
                        .unwrap_or("");
                    let is_starred = self.cache.is_url_bookmarked(&engine.profile, active_url_str);
                    let (star_glyph, star_col, star_tip) = if is_starred {
                        ("★", colors.accent, "Edit bookmark (Ctrl/Cmd+D)")
                    } else {
                        ("☆", colors.text_muted, "Bookmark this page (Ctrl/Cmd+D)")
                    };
                    if ui
                        .add(
                            Button::new(RichText::new(star_glyph).size(15.0).color(star_col))
                                .min_size(Vec2::splat(24.0)),
                        )
                        .on_hover_text(star_tip)
                        .clicked()
                    {
                        self.trigger_bookmark_active(engine);
                    }

                    // Omnibox URL / Search input fills remaining horizontal space.
                    let omnibox_id = Id::unique("astralis_omnibox_input");
                    let hint = if is_incognito {
                        "Search privately or enter address"
                    } else {
                        "Search or enter address"
                    };
                    let resp = ui.add_sized(
                        ui.available_size(),
                        TextEdit::singleline(&mut self.omnibox_text)
                            .id(omnibox_id)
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
                        && let Some(mut state) = TextEditState::load(ui.ctx(), omnibox_id)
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
                    }
                });
            });
        });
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
                                        let glyph = bookmark_favicon_glyph(&bm.url);
                                        let label =
                                            format!("{glyph} {}", truncate_text(&bm.title, 20));
                                        let item_resp = ui
                                            .add(
                                                Button::new(
                                                    RichText::new(label)
                                                        .small()
                                                        .color(colors.text_primary),
                                                )
                                                .fill(colors.panel_bg)
                                                .stroke(Stroke::new(0.5, colors.border))
                                                .corner_radius(CornerRadius::same(5)),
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
                                        if ui
                                            .add(
                                                Button::new(
                                                    RichText::new("+")
                                                        .size(10.0)
                                                        .color(colors.text_muted),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_text("Open bookmark in new tab")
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
                        if ui
                            .small_button("★ All")
                            .on_hover_text("Open Bookmarks Manager (astralis://bookmarks)")
                            .clicked()
                        {
                            self.omnibox_dirty = false;
                            let url = Url::parse("astralis://bookmarks").expect("valid URL");
                            engine.navigate_active(url);
                        }
                        if ui
                            .small_button("+ Pin")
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

                if ui
                    .button("▲")
                    .on_hover_text("Previous match (Shift+Enter)")
                    .clicked()
                {
                    step_delta = -1;
                }
                if ui
                    .button("▼")
                    .on_hover_text("Next match (Enter)")
                    .clicked()
                {
                    step_delta = 1;
                }

                if ui
                    .button("×")
                    .on_hover_text("Close Find bar (Esc)")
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

    fn render_side_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_tab: DrawerTab,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        is_incognito: bool,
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
                    for (tab, label) in [
                        (DrawerTab::Bookmarks, "⭐ Bookmarks"),
                        (DrawerTab::History, "🕘 History"),
                        (DrawerTab::Passwords, "🔑 Vault"),
                        (DrawerTab::Extensions, "🧩 Ext"),
                        (DrawerTab::Themes, "🎨 Theme"),
                        (DrawerTab::Security, "🛡 Sec"),
                        (DrawerTab::System, "⚙ Sys"),
                    ] {
                        if ui.selectable_label(active_tab == tab, label).clicked() {
                            if active_tab != tab {
                                self.invalidate_cache_for_drawer(tab);
                            }
                            self.active_drawer = Some(tab);
                        }
                    }
                    if ui.button("×").on_hover_text("Close sidebar").clicked() {
                        self.active_drawer = None;
                    }
                });
                ui.separator();

                ScrollArea::vertical().show(ui, |ui| match active_tab {
                    DrawerTab::Bookmarks => {
                        self.render_bookmarks_drawer(ui, engine, active_meta, colors);
                    }
                    DrawerTab::History => self.render_history_drawer(ui, engine, colors),
                    DrawerTab::Passwords => self.render_passwords_drawer(ui, engine, active_meta),
                    DrawerTab::Extensions => self.render_extensions_drawer(ui, engine),
                    DrawerTab::Themes => self.render_themes_drawer(ui, engine, colors, is_incognito),
                    DrawerTab::Security => self.render_security_drawer(ui, engine),
                    DrawerTab::System => self.render_system_drawer(ui, engine),
                });
            });
    }

    fn render_bookmarks_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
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
                        if ui.small_button("×").on_hover_text("Delete bookmark").clicked() {
                            delete_id = Some(bm.id.clone());
                        }
                        if ui.small_button("Edit").clicked() {
                            edit_bm = Some(bm.clone());
                        }
                        let pin_icon = if bm.pinned { "★" } else { "☆" };
                        if ui
                            .small_button(pin_icon)
                            .on_hover_text(if bm.pinned {
                                "Unpin from Bookmarks Bar"
                            } else {
                                "Pin to Bookmarks Bar"
                            })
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
                ui.label(
                    RichText::new(format!("📁 {} · {}", bm.folder, truncate_text(&bm.url, 44)))
                        .small()
                        .color(colors.text_muted),
                );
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
        ui.collapsing("Import / Export Netscape HTML", |ui| {
            ui.label("HTML file path:");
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
                            self.bm_status_msg =
                                Some(format!("Imported {n} bookmark(s) from '{}'.", path.display()));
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
        });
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
                        if ui.small_button("×").on_hover_text("Remove entry").clicked() {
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
    ) {
        ui.heading("Passwords & Passkeys");

        if let Some(ref msg) = self.pw_status_msg {
            ui.label(RichText::new(msg).small());
        }

        // Quick autofill section for current site
        if let Some(url) = active_meta.and_then(|m| m.url.as_ref()) {
            let matches: Vec<PasswordEntry> = engine
                .profile
                .vault
                .read()
                .find_passwords_for_url(url)
                .into_iter()
                .cloned()
                .collect();
            if !matches.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(format!("Matches for current page ({})", matches.len())).strong());
                for entry in matches {
                    ui.horizontal(|ui| {
                        ui.label(format!("{} ({})", entry.title, entry.username));
                        if ui.button("Autofill").clicked()
                            && let Some(wv) = engine.active_webview()
                        {
                            let script = build_autofill_script(&entry.username, &entry.password);
                            wv.evaluate_javascript(script, |_| {});
                            self.pw_status_msg =
                                Some(format!("Autofilled credentials for '{}'.", entry.username));
                        }
                    });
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
        for entry in &entries {
            ui.group(|ui| {
                ui.horizontal(|ui| {
                    ui.strong(&entry.title);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Delete").clicked() {
                            delete_id = Some(entry.id.clone());
                        }
                        if ui.button("Fill").clicked()
                            && let Some(wv) = engine.active_webview()
                        {
                            let script = build_autofill_script(&entry.username, &entry.password);
                            wv.evaluate_javascript(script, |_| {});
                            self.pw_status_msg =
                                Some(format!("Autofilled '{}'.", entry.username));
                        }
                    });
                });
                ui.label(RichText::new(format!("{} · {}", entry.origin, entry.username)).small());
            });
        }
        if let Some(id) = delete_id {
            engine.profile.vault.write().delete_password(&id);
            let _ = engine.profile.save_vault();
            self.cache.invalidate_vault();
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
                let origin = Url::parse(&self.pw_new_url)
                    .map(|u| astralis_vault::normalize_origin(&u))
                    .unwrap_or_else(|_| self.pw_new_url.clone());
                let title = if self.pw_new_title.trim().is_empty() {
                    origin.clone()
                } else {
                    self.pw_new_title.clone()
                };
                engine.profile.vault.write().add_password(PasswordEntry {
                    id: String::new(),
                    title,
                    origin,
                    url: self.pw_new_url.clone(),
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
        ui.collapsing("Import / Export Vault", |ui| {
            ui.label("Import (Chrome/Firefox/Safari/Bitwarden/Chromium SQLite):");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.pw_import_path);
                if ui.button("Import").clicked() && !self.pw_import_path.trim().is_empty() {
                    let path = PathBuf::from(self.pw_import_path.trim());
                    match engine
                        .profile
                        .import_passwords_from_file(&path, &ImportOptions::default())
                    {
                        Ok(rep) => {
                            self.cache.invalidate_vault();
                            self.pw_status_msg = Some(format!(
                                "Imported {} ({:?}, skipped {}, failed {})",
                                rep.imported, rep.format_detected, rep.skipped, rep.failed
                            ));
                        }
                        Err(err) => {
                            self.pw_status_msg = Some(format!("Import error: {err}"));
                        }
                    }
                }
            });

            ui.label("Export encrypted .avault file:");
            ui.horizontal(|ui| {
                ui.text_edit_singleline(&mut self.pw_export_path);
                if ui.button("Export").clicked() && !self.pw_export_path.trim().is_empty() {
                    let path = PathBuf::from(self.pw_export_path.trim());
                    match engine.profile.export_vault_file(&path, None) {
                        Ok(()) => {
                            self.pw_status_msg =
                                Some(format!("Exported .avault to '{}'.", path.display()));
                        }
                        Err(err) => {
                            self.pw_status_msg = Some(format!("Export error: {err}"));
                        }
                    }
                }
            });
        });
    }

    fn render_extensions_drawer(&mut self, ui: &mut Ui, engine: &Rc<BrowserEngine>) {
        ui.heading("Extensions (MV2 / MV3)");

        if let Some(ref msg) = self.ext_status_msg {
            ui.label(RichText::new(msg).small());
        }

        ui.label("Load extension (unpacked dir, .zip, .xpi, or .crx):");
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

    fn render_system_drawer(&mut self, ui: &mut Ui, engine: &Rc<BrowserEngine>) {
        ui.heading("Updates & System");
        ui.label(format!("Astralis v{}", crate::VERSION));
        ui.label(format!("Profile: {}", engine.profile.profile_name));
        ui.label(format!("Keyring: {}", engine.profile.keyring_backend));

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
}

fn truncate_text(input: &str, max_chars: usize) -> String {
    if input.chars().count() > max_chars {
        let s: String = input.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{s}…")
    } else {
        input.to_string()
    }
}

fn bookmark_favicon_glyph(url: &str) -> &'static str {
    if url.starts_with("astralis://") {
        "✦"
    } else if url.starts_with("https://") {
        "◈"
    } else if url.starts_with("file://") {
        "📄"
    } else {
        "🌐"
    }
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

/// Builds a safe, JSON-escaped JavaScript snippet that fills visible username and password
/// inputs on the active page and dispatches standard `input` and `change` events.
pub fn build_autofill_script(username: &str, password: &str) -> String {
    let user_json = serde_json::to_string(username).unwrap_or_else(|_| "\"\"".to_string());
    let pass_json = serde_json::to_string(password).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function() {{
  const u = {user_json};
  const p = {pass_json};
  function fill(el, val) {{
    if (!el) return;
    el.focus();
    el.value = val;
    el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
  }}
  const passEl = document.querySelector('input[type="password"]');
  const userEl = document.querySelector('input[type="email"], input[autocomplete="username"], input[name*="user" i], input[name*="email" i], input[type="text"]');
  if (userEl) fill(userEl, u);
  if (passEl) fill(passEl, p);
}})();"#
    )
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
}
