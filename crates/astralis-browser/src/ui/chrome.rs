//! Themeable `egui 0.38` browser chrome for Astralis.
//!
//! Renders:
//! - Tab strip (normal & purple-shield incognito tabs, loading indicators, `+` & `+ Private`)
//! - Navigation toolbar (Back, Forward, Reload/Stop, Security/TLS + tracker badge, Omnibox,
//!   Zoom indicator, Vault/Passwords button, Extensions button, Theme quick-switcher, Settings)
//! - Collapsible right side-drawer with 5 interactive tabs:
//!   1. Passwords & Passkeys (search, autofill, add/delete, password generator, passkeys, import/export)
//!   2. Extensions (MV2/MV3 badge, enable/disable, allow-in-incognito, load from path, uninstall)
//!   3. Themes (live click-to-switch across built-ins + custom TOML/JSON themes, reload button)
//!   4. Security & Privacy (HTTPS mode selector, content blocker toggle + stats, encrypted cache, cookies, incognito purge)
//!   5. Updates & System (GitHub Releases update check/install, Servo memory report, profile/keyring info)
//! - Modal dialogs for web `alert()` / `confirm()` / `prompt()` and origin permission prompts
//! - Servo WebView FBO blit callback on `LayerId::background()`

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use astralis_security::{HttpsMode, PermissionDecision, SecurityBadge};
use astralis_updater::{
    AutoUpdater, UpdateCheckResult, UpdateConfig, UpdateInfo, apply_update,
    current_update_target_path,
};
use astralis_vault::{ImportOptions, PasswordEntry, PasswordGenOptions, Vault};
use crossbeam_channel::{Receiver, unbounded};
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

/// Active tab inside the collapsible right side-drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawerTab {
    Passwords,
    Extensions,
    Themes,
    Security,
    System,
}

/// Asynchronous updater background task message.
enum UpdaterMessage {
    Checked(std::result::Result<UpdateCheckResult, String>),
    Installed(std::result::Result<String, String>),
}

/// Interactive browser chrome state owned by the desktop window.
pub struct BrowserChrome {
    pub omnibox_text: String,
    pub omnibox_dirty: bool,
    pub focus_omnibox_requested: bool,
    pub active_drawer: Option<DrawerTab>,
    pub webview_rect: egui::Rect,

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
    pub fn new(initial_url: &Url) -> Self {
        Self {
            omnibox_text: initial_url.to_string(),
            omnibox_dirty: false,
            focus_omnibox_requested: false,
            active_drawer: None,
            webview_rect: egui::Rect::NOTHING,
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
        }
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

    /// Renders all Astralis UI chrome, dialogs, drawer, and queues the Servo FBO blit callback.
    pub fn render(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        offscreen_ctx: &Rc<OffscreenRenderingContext>,
    ) {
        self.poll_updater_channel();

        let is_incognito = engine.is_active_tab_private();
        let (visuals, colors) = {
            let mgr = engine.profile.themes.read();
            (
                mgr.to_egui_visuals(is_incognito),
                mgr.chrome_colors(is_incognito),
            )
        };
        ui.ctx().set_visuals(visuals);

        let tabs = engine.tabs_metadata();
        let active_meta = engine.active_tab_metadata();
        let is_doc_fullscreen = active_meta.as_ref().is_some_and(|m| m.is_fullscreen);
        self.sync_from_active_tab(active_meta.as_ref());

        // 1. Top Tab Strip + Navigation Toolbar (hidden only during DOM fullscreen).
        if !is_doc_fullscreen {
            self.render_tab_strip(ui, engine, &tabs, active_meta.as_ref(), colors, is_incognito);
            self.render_toolbar(ui, engine, active_meta.as_ref(), colors, is_incognito);
        }

        // 2. Collapsible Right Side-Drawer (Passwords, Extensions, Themes, Security, System).
        if let Some(drawer_tab) = self.active_drawer {
            self.render_side_drawer(ui, engine, drawer_tab, active_meta.as_ref(), colors, is_incognito);
        }

        // 3. Remaining viewport rectangle belongs to the active Servo WebView.
        let webview_rect = ui.available_rect_before_wrap();
        self.webview_rect = webview_rect;

        // Resize active Servo WebView if its physical viewport dimensions changed.
        let scale = Scale::<f32, DeviceIndependentPixel, DevicePixel>::new(ui.ctx().pixels_per_point());
        let phys_w = (webview_rect.width() * scale.get()).round().max(1.0) as u32;
        let phys_h = (webview_rect.height() * scale.get()).round().max(1.0) as u32;
        if let Some(active_wv) = engine.active_webview() {
            let current = active_wv.size();
            if (current.width as u32) != phys_w || (current.height as u32) != phys_h {
                active_wv.resize(PhysicalSize::new(phys_w, phys_h));
            }
            active_wv.paint();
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

        // 4. Status bar link-hover tooltip.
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

        // 5. Web content modals (alert/confirm/prompt) and permission prompts.
        self.render_active_dialogs(ui.ctx(), engine);
        self.render_permission_prompts(ui.ctx(), engine);
    }

    fn render_tab_strip(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        tabs: &[TabMetadata],
        active_meta: Option<&TabMetadata>,
        colors: astralis_theme::ChromeColors,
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
                                            }
                                            let close = ui.add(
                                                Button::new(RichText::new("×").size(12.0))
                                                    .frame(false),
                                            );
                                            if close.clicked() {
                                                engine.close_tab(tab.id);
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
        colors: astralis_theme::ChromeColors,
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

                    // Theme quick-switcher button
                    let theme_active = self.active_drawer == Some(DrawerTab::Themes);
                    if ui
                        .selectable_label(theme_active, "🎨")
                        .on_hover_text("Themes")
                        .clicked()
                    {
                        self.toggle_drawer(DrawerTab::Themes);
                    }

                    // Extensions button + badge
                    let ext_count = engine
                        .profile
                        .extensions
                        .list_extensions()
                        .into_iter()
                        .filter(|e| e.enabled)
                        .count();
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

                    // Passwords & Passkeys button + matching credential count badge
                    let matching_pw_count = active_meta
                        .and_then(|m| m.url.as_ref())
                        .map(|u| engine.profile.vault.read().find_passwords_for_url(u).len())
                        .unwrap_or(0);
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

    fn render_side_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_tab: DrawerTab,
        active_meta: Option<&TabMetadata>,
        colors: astralis_theme::ChromeColors,
        is_incognito: bool,
    ) {
        let frame = Frame::default()
            .fill(colors.panel_bg)
            .stroke(Stroke::new(1.0, colors.border))
            .inner_margin(egui::Margin::same(12));

        Panel::right("astralis_drawer")
            .resizable(true)
            .default_size(350.0)
            .min_size(280.0)
            .max_size(520.0)
            .frame(frame)
            .show(ui, |ui| {
                // Drawer header navigation tabs
                ui.horizontal(|ui| {
                    for (tab, label) in [
                        (DrawerTab::Passwords, "🔑 Vault"),
                        (DrawerTab::Extensions, "🧩 Ext"),
                        (DrawerTab::Themes, "🎨 Theme"),
                        (DrawerTab::Security, "🛡 Sec"),
                        (DrawerTab::System, "⚙ Sys"),
                    ] {
                        if ui.selectable_label(active_tab == tab, label).clicked() {
                            self.active_drawer = Some(tab);
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("×").on_hover_text("Close sidebar").clicked() {
                            self.active_drawer = None;
                        }
                    });
                });
                ui.separator();

                ScrollArea::vertical().show(ui, |ui| match active_tab {
                    DrawerTab::Passwords => self.render_passwords_drawer(ui, engine, active_meta),
                    DrawerTab::Extensions => self.render_extensions_drawer(ui, engine),
                    DrawerTab::Themes => self.render_themes_drawer(ui, engine, colors, is_incognito),
                    DrawerTab::Security => self.render_security_drawer(ui, engine),
                    DrawerTab::System => self.render_system_drawer(ui, engine),
                });
            });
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

        let extensions = engine.profile.extensions.list_extensions();
        if extensions.is_empty() {
            ui.label("No extensions installed.");
            return;
        }

        let mut changed = false;
        for ext in extensions {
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
        }
    }

    fn render_themes_drawer(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        _colors: astralis_theme::ChromeColors,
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
