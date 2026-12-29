//! Chrome-style right-click context menu, QR Code / Share / Print modals,
//! minimal pure-Rust PDF 1.4 encoder, and Reading Mode article extractor.

use std::time::{Duration, Instant};

use astralis_theme::ChromeColors;
use base64::Engine as _;
use crossbeam_channel::{Receiver, Sender, unbounded};
use egui::{
    Align, Align2, Area, Button, Color32, ColorImage, Context, CornerRadius, FontId, Frame, Id,
    Key, Layout, Modal, Order, PointerButton, Pos2, Rect, RichText, Sense, Shadow, Stroke,
    TextEdit, TextureHandle, TextureOptions, Ui, Vec2, pos2,
};
use image::ExtendedColorType;
use image::codecs::jpeg::JpegEncoder;
use serde::Deserialize;
use servo::{
    ContextMenu, ContextMenuAction, ContextMenuElementInformation,
    ContextMenuElementInformationFlags, ContextMenuItem,
};
use url::Url;

use crate::protocols::{ReaderBlock, ReaderDocument};
use crate::ui::icons::{self, Icon};
use crate::ui::qr::QrCode;

/// Width of the Chrome-style context menu popup in logical pixels.
const CONTEXT_MENU_WIDTH: f32 = 276.0;
/// Height of a single context menu row in logical pixels.
const CONTEXT_MENU_ROW_HEIGHT: f32 = 28.0;
/// Width of the left icon gutter (aligned across rows with and without icons).
const CONTEXT_MENU_ICON_GUTTER: f32 = 24.0;

/// Active page state passed to [`render_context_menu`] to compute item enablement and URLs.
#[derive(Debug, Clone)]
pub struct ContextMenuPageState {
    pub url: Option<Url>,
    pub title: String,
    pub is_private: bool,
    pub can_go_back: bool,
    pub can_go_forward: bool,
}

/// Enablement flags for page-level actions in the Chrome-style context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextMenuCapabilities {
    pub can_reading_mode: bool,
    pub can_qr_code: bool,
    pub can_translate: bool,
    pub can_share: bool,
    pub can_view_source: bool,
    pub can_save_page: bool,
    pub can_print: bool,
    pub can_inspect: bool,
}

/// Computes which page-level context menu actions are enabled for `url`.
pub fn context_menu_capabilities(url: Option<&Url>) -> ContextMenuCapabilities {
    let is_internal_or_missing =
        url.is_none_or(|u| matches!(u.scheme(), "astralis" | "about"));
    let is_http_or_https = url.is_some_and(|u| matches!(u.scheme(), "http" | "https"));

    ContextMenuCapabilities {
        can_reading_mode: !is_internal_or_missing,
        can_qr_code: !is_internal_or_missing,
        can_translate: is_http_or_https,
        can_share: !is_internal_or_missing,
        can_view_source: url.is_some(),
        can_save_page: url.is_some(),
        can_print: url.is_some(),
        can_inspect: url.is_some(),
    }
}

/// Action returned by [`render_context_menu`] to `chrome.rs` so context menu rendering
/// stays decoupled from `BrowserChrome` internals.
#[derive(Debug, Clone, PartialEq)]
pub enum ContextMenuOutcome {
    None,
    Dismiss,
    ServoAction(ContextMenuAction),
    Back,
    Forward,
    Reload,
    OpenUrlInNewTab { url: Url, private: bool },
    CopyText(String),
    SaveImageAs(Url),
    SavePageAs,
    PrintPage,
    OpenReadingMode,
    OpenQrModal(String),
    TranslateToEnglish(Url),
    OpenShareModal { title: String, url: String },
    ViewPageSource,
    InspectAtPoint { css_x: f32, css_y: f32 },
}

/// Platform-aware ASCII shortcut label helpers (zero Unicode glyph dependency).
fn shortcut_back() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Cmd+Left Arrow"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "Alt+Left Arrow"
    }
}

fn shortcut_forward() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Cmd+Right Arrow"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "Alt+Right Arrow"
    }
}

fn shortcut_cmd(key: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        format!("Cmd+{key}")
    }
    #[cfg(not(target_os = "macos"))]
    {
        format!("Ctrl+{key}")
    }
}

fn shortcut_reading_mode() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Option+Shift+R"
    }
    #[cfg(not(target_os = "macos"))]
    {
        "Alt+Shift+R"
    }
}

/// Checks whether Servo reported `target` as enabled inside `items`.
pub fn servo_action_enabled(items: &[ContextMenuItem], target: ContextMenuAction) -> Option<bool> {
    items.iter().find_map(|item| match item {
        ContextMenuItem::Item {
            action, enabled, ..
        } if *action == target => Some(*enabled),
        _ => None,
    })
}

/// Visible top context-sensitive sections computed from `element_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextMenuSections {
    pub show_link: bool,
    pub show_image: bool,
    pub show_editable: bool,
    pub show_selection_only: bool,
}

/// Determines which context-aware sections appear above the standard page actions.
pub fn context_menu_sections(element_info: &ContextMenuElementInformation) -> ContextMenuSections {
    let show_link = element_info
        .flags
        .contains(ContextMenuElementInformationFlags::Link)
        && element_info.link_url.is_some();
    let show_image = element_info
        .flags
        .contains(ContextMenuElementInformationFlags::Image)
        && element_info.image_url.is_some();
    let show_editable = element_info
        .flags
        .contains(ContextMenuElementInformationFlags::EditableText);
    let show_selection_only = !show_editable
        && element_info
            .flags
            .contains(ContextMenuElementInformationFlags::Selection);

    ContextMenuSections {
        show_link,
        show_image,
        show_editable,
        show_selection_only,
    }
}

/// Renders the Chrome-style right-click context menu for an active [`servo::ContextMenu`].
///
/// Returns `(outcome, menu_rect)`. Does NOT dismiss on secondary mouse button release so
/// releasing right-click after opening the menu never closes it prematurely.
pub fn render_context_menu(
    ctx: &Context,
    menu: &ContextMenu,
    anchor_pos: Pos2,
    inspect_css_point: (f32, f32),
    page: &ContextMenuPageState,
    colors: ChromeColors,
) -> (ContextMenuOutcome, Rect) {
    render_context_menu_from_info(
        ctx,
        menu.element_info(),
        menu.items(),
        anchor_pos,
        inspect_css_point,
        page,
        colors,
    )
}

/// Renders the Chrome-style right-click context menu from raw hit-test information and items.
pub fn render_context_menu_from_info(
    ctx: &Context,
    element_info: &ContextMenuElementInformation,
    items: &[ContextMenuItem],
    anchor_pos: Pos2,
    inspect_css_point: (f32, f32),
    page: &ContextMenuPageState,
    colors: ChromeColors,
) -> (ContextMenuOutcome, Rect) {
    let viewport = ctx.content_rect().shrink(4.0);
    let clamped_anchor = pos2(
        anchor_pos.x.clamp(viewport.min.x, (viewport.max.x - 40.0).max(viewport.min.x)),
        anchor_pos.y.clamp(viewport.min.y, (viewport.max.y - 40.0).max(viewport.min.y)),
    );

    let caps = context_menu_capabilities(page.url.as_ref());
    let sections = context_menu_sections(element_info);
    let mut outcome = ContextMenuOutcome::None;

    let menu_frame = Frame::NONE
        .fill(colors.panel_bg)
        .stroke(Stroke::new(1.0, colors.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(5, 6))
        .shadow(Shadow {
            offset: [0, 6],
            blur: 18,
            spread: 0,
            color: Color32::from_black_alpha(115),
        });

    let area_resp = Area::new(Id::unique("astralis_context_menu"))
        .order(Order::Foreground)
        .fixed_pos(clamped_anchor)
        .constrain_to(viewport)
        .interactable(true)
        .show(ctx, |ui| {
            menu_frame.show(ui, |ui| {
                ui.set_width(CONTEXT_MENU_WIDTH);
                ui.spacing_mut().item_spacing = Vec2::new(0.0, 1.0);

                // --- Context-aware top sections ---
                if sections.show_link
                    && let Some(ref link_url) = element_info.link_url
                {
                    if context_menu_row(
                        ui,
                        Some(Icon::NewTab),
                        "Open link in new tab",
                        "",
                        true,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::OpenUrlInNewTab {
                            url: link_url.clone(),
                            private: page.is_private,
                        };
                    }
                    if context_menu_row(
                        ui,
                        Some(Icon::Shield),
                        "Open link in incognito tab",
                        "",
                        true,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::OpenUrlInNewTab {
                            url: link_url.clone(),
                            private: true,
                        };
                    }
                    if context_menu_row(
                        ui,
                        Some(Icon::Copy),
                        "Copy link address",
                        "",
                        true,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::CopyText(link_url.to_string());
                    }
                    context_menu_divider(ui, colors);
                }

                if sections.show_image
                    && let Some(ref image_url) = element_info.image_url
                {
                    if context_menu_row(
                        ui,
                        Some(Icon::NewTab),
                        "Open image in new tab",
                        "",
                        true,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::OpenUrlInNewTab {
                            url: image_url.clone(),
                            private: page.is_private,
                        };
                    }
                    if context_menu_row(
                        ui,
                        Some(Icon::Save),
                        "Save image as...",
                        "",
                        true,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::SaveImageAs(image_url.clone());
                    }
                    if context_menu_row(
                        ui,
                        Some(Icon::Copy),
                        "Copy image address",
                        "",
                        true,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::CopyText(image_url.to_string());
                    }
                    context_menu_divider(ui, colors);
                }

                if sections.show_editable {
                    let can_cut = servo_action_enabled(items, ContextMenuAction::Cut).unwrap_or(false);
                    let can_copy = servo_action_enabled(items, ContextMenuAction::Copy).unwrap_or(false);
                    let can_paste = servo_action_enabled(items, ContextMenuAction::Paste).unwrap_or(true);
                    let can_select_all =
                        servo_action_enabled(items, ContextMenuAction::SelectAll).unwrap_or(true);

                    if context_menu_row(ui, None, "Cut", &shortcut_cmd("X"), can_cut, colors)
                        .clicked()
                    {
                        outcome = ContextMenuOutcome::ServoAction(ContextMenuAction::Cut);
                    }
                    if context_menu_row(ui, None, "Copy", &shortcut_cmd("C"), can_copy, colors)
                        .clicked()
                    {
                        outcome = ContextMenuOutcome::ServoAction(ContextMenuAction::Copy);
                    }
                    if context_menu_row(ui, None, "Paste", &shortcut_cmd("V"), can_paste, colors)
                        .clicked()
                    {
                        outcome = ContextMenuOutcome::ServoAction(ContextMenuAction::Paste);
                    }
                    if context_menu_row(
                        ui,
                        None,
                        "Select all",
                        &shortcut_cmd("A"),
                        can_select_all,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::ServoAction(ContextMenuAction::SelectAll);
                    }
                    context_menu_divider(ui, colors);
                } else if sections.show_selection_only {
                    let can_copy =
                        servo_action_enabled(items, ContextMenuAction::Copy).unwrap_or(true);
                    if context_menu_row(
                        ui,
                        Some(Icon::Copy),
                        "Copy",
                        &shortcut_cmd("C"),
                        can_copy,
                        colors,
                    )
                    .clicked()
                    {
                        outcome = ContextMenuOutcome::ServoAction(ContextMenuAction::Copy);
                    }
                    context_menu_divider(ui, colors);
                }

                // --- Standard Page Sections (exact order from Chrome reference) ---
                // 1. Back / Forward / Reload
                if context_menu_row(
                    ui,
                    None,
                    "Back",
                    shortcut_back(),
                    page.can_go_back,
                    colors,
                )
                .clicked()
                {
                    outcome = ContextMenuOutcome::Back;
                }
                if context_menu_row(
                    ui,
                    None,
                    "Forward",
                    shortcut_forward(),
                    page.can_go_forward,
                    colors,
                )
                .clicked()
                {
                    outcome = ContextMenuOutcome::Forward;
                }
                if context_menu_row(ui, None, "Reload", &shortcut_cmd("R"), true, colors).clicked()
                {
                    outcome = ContextMenuOutcome::Reload;
                }

                context_menu_divider(ui, colors);

                // 2. Save as... / Print... / Open in reading mode
                if context_menu_row(
                    ui,
                    None,
                    "Save as...",
                    &shortcut_cmd("S"),
                    caps.can_save_page,
                    colors,
                )
                .clicked()
                {
                    outcome = ContextMenuOutcome::SavePageAs;
                }
                if context_menu_row(
                    ui,
                    None,
                    "Print...",
                    &shortcut_cmd("P"),
                    caps.can_print,
                    colors,
                )
                .clicked()
                {
                    outcome = ContextMenuOutcome::PrintPage;
                }
                if context_menu_row(
                    ui,
                    None,
                    "Open in reading mode",
                    shortcut_reading_mode(),
                    caps.can_reading_mode,
                    colors,
                )
                .clicked()
                {
                    outcome = ContextMenuOutcome::OpenReadingMode;
                }

                context_menu_divider(ui, colors);

                // 3. Create QR Code for this page
                if context_menu_row(
                    ui,
                    Some(Icon::QrCode),
                    "Create QR Code for this page",
                    "",
                    caps.can_qr_code,
                    colors,
                )
                .clicked()
                    && let Some(ref url) = page.url
                {
                    outcome = ContextMenuOutcome::OpenQrModal(url.to_string());
                }

                context_menu_divider(ui, colors);

                // 4. Translate to English
                if context_menu_row(
                    ui,
                    Some(Icon::Translate),
                    "Translate to English",
                    "",
                    caps.can_translate,
                    colors,
                )
                .clicked()
                    && let Some(ref url) = page.url
                {
                    outcome = ContextMenuOutcome::TranslateToEnglish(url.clone());
                }

                context_menu_divider(ui, colors);

                // 5. Share...
                if context_menu_row(
                    ui,
                    Some(Icon::Share),
                    "Share...",
                    "",
                    caps.can_share,
                    colors,
                )
                .clicked()
                    && let Some(ref url) = page.url
                {
                    outcome = ContextMenuOutcome::OpenShareModal {
                        title: page.title.clone(),
                        url: url.to_string(),
                    };
                }

                context_menu_divider(ui, colors);

                // 6. View page source / Inspect
                if context_menu_row(
                    ui,
                    None,
                    "View page source",
                    &shortcut_cmd("U"),
                    caps.can_view_source,
                    colors,
                )
                .clicked()
                {
                    outcome = ContextMenuOutcome::ViewPageSource;
                }
                if context_menu_row(ui, None, "Inspect", "", caps.can_inspect, colors).clicked() {
                    outcome = ContextMenuOutcome::InspectAtPoint {
                        css_x: inspect_css_point.0,
                        css_y: inspect_css_point.1,
                    };
                }
            });
        });

    let menu_rect = area_resp.response.rect;

    if outcome == ContextMenuOutcome::None {
        let should_dismiss = ctx.input(|i| {
            if i.key_pressed(Key::Escape) {
                return true;
            }
            if i.smooth_scroll_delta != Vec2::ZERO {
                return true;
            }
            let outside_click = i.pointer.button_pressed(PointerButton::Primary)
                || i.pointer.button_pressed(PointerButton::Middle);
            if outside_click
                && let Some(pos) = i.pointer.interact_pos()
                && !menu_rect.contains(pos)
            {
                return true;
            }
            false
        });
        if should_dismiss {
            outcome = ContextMenuOutcome::Dismiss;
        }
    }

    (outcome, menu_rect)
}

fn context_menu_row(
    ui: &mut Ui,
    icon: Option<Icon>,
    label: &str,
    shortcut: &str,
    enabled: bool,
    colors: ChromeColors,
) -> egui::Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) =
        ui.allocate_exact_size(Vec2::new(CONTEXT_MENU_WIDTH, CONTEXT_MENU_ROW_HEIGHT), sense);

    if enabled && response.is_pointer_button_down_on() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), colors.tab_active_bg);
    } else if enabled && response.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), colors.tab_hover_bg);
    }

    let text_color = if enabled {
        colors.text_primary
    } else {
        colors.text_muted.gamma_multiply(0.55)
    };
    let shortcut_color = if enabled {
        colors.text_muted
    } else {
        colors.text_muted.gamma_multiply(0.45)
    };

    let left_pad = 8.0;
    if let Some(ic) = icon {
        let icon_center = pos2(rect.min.x + left_pad + 8.0, rect.center().y);
        icons::paint_icon(ui.painter(), icon_center, 15.0, ic, text_color);
    }

    let label_x = rect.min.x + left_pad + CONTEXT_MENU_ICON_GUTTER;
    ui.painter().text(
        pos2(label_x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(13.0),
        text_color,
    );

    if !shortcut.is_empty() {
        ui.painter().text(
            pos2(rect.max.x - 10.0, rect.center().y),
            Align2::RIGHT_CENTER,
            shortcut,
            FontId::proportional(12.0),
            shortcut_color,
        );
    }

    response
}

fn context_menu_divider(ui: &mut Ui, colors: ChromeColors) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(CONTEXT_MENU_WIDTH, 9.0), Sense::hover());
    let y = rect.center().y;
    ui.painter().line_segment(
        [pos2(rect.min.x + 4.0, y), pos2(rect.max.x - 4.0, y)],
        Stroke::new(1.0, colors.border),
    );
}

// ---------------------------------------------------------------------------
// URL & File Helpers
// ---------------------------------------------------------------------------

/// Constructs the Google Translate URL for translating `page_url` into English.
pub fn build_google_translate_url(page_url: &Url) -> Option<Url> {
    if !matches!(page_url.scheme(), "http" | "https") {
        return None;
    }
    Url::parse_with_params(
        "https://translate.google.com/translate",
        &[("sl", "auto"), ("tl", "en"), ("u", page_url.as_str())],
    )
    .ok()
}

/// Builds a sanitized cross-platform filename for a page title/URL and extension `ext` (without dot).
pub fn suggested_filename_for_page(title: &str, url: Option<&Url>, ext: &str) -> String {
    let raw_stem = if !title.trim().is_empty() {
        title.trim()
    } else {
        url.and_then(|u| u.host_str())
            .filter(|h| !h.is_empty())
            .unwrap_or("page")
    };

    let mut clean = String::with_capacity(raw_stem.len().min(64));
    let mut prev_dash = false;
    for ch in raw_stem.chars().take(64) {
        if ch.is_ascii_alphanumeric() {
            clean.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace() || ch == '.') && !prev_dash && !clean.is_empty() {
            clean.push('-');
            prev_dash = true;
        }
    }
    let stem = clean.trim_matches('-');
    let stem = if stem.is_empty() { "page" } else { stem };
    let ext = ext.trim_start_matches('.');
    format!("{stem}.{ext}")
}

/// Infers a clean default filename for saving an image URL (handling `data:image/...` too).
pub fn suggested_filename_for_image(url: &Url) -> String {
    if url.scheme().eq_ignore_ascii_case("data") {
        let rest = url.path();
        let meta = rest.split(',').next().unwrap_or_default().to_ascii_lowercase();
        let ext = if meta.contains("image/jpeg") || meta.contains("image/jpg") {
            "jpg"
        } else if meta.contains("image/webp") {
            "webp"
        } else if meta.contains("image/gif") {
            "gif"
        } else if meta.contains("image/svg") {
            "svg"
        } else {
            "png"
        };
        return format!("image.{ext}");
    }

    if let Some(seg) = url
        .path_segments()
        .and_then(|mut s| s.rfind(|part| !part.is_empty()))
    {
        let sanitized: String = seg
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .take(80)
            .collect();
        if !sanitized.is_empty() && sanitized.contains('.') {
            return sanitized;
        }
        if !sanitized.is_empty() {
            return format!("{sanitized}.png");
        }
    }
    "image.png".to_string()
}

/// Decodes a `data:` URL payload (base64 or percent-encoded) into raw bytes.
pub fn decode_data_url_bytes(url: &Url) -> Option<Vec<u8>> {
    if !url.scheme().eq_ignore_ascii_case("data") {
        return None;
    }
    let raw = url.as_str().strip_prefix("data:")?;
    let (meta, body) = raw.split_once(',')?;
    if meta.to_ascii_lowercase().contains(";base64") {
        let cleaned: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        base64::engine::general_purpose::STANDARD
            .decode(cleaned)
            .ok()
    } else {
        Some(percent_decode_bytes(body))
    }
}

fn percent_decode_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// QR Code Modal
// ---------------------------------------------------------------------------

/// Action returned by [`QrCodeModalState::show`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrModalAction {
    None,
    Close,
    SavePng {
        suggested_filename: String,
        png_bytes: Vec<u8>,
    },
}

/// Self-contained state for the "Create QR Code for this page" modal dialog.
pub struct QrCodeModalState {
    pub url_input: String,
    last_encoded_input: String,
    qr_result: Result<QrCode, String>,
    copied_until: Option<Instant>,
    pub status_message: Option<String>,
}

fn encode_qr_input(raw: &str) -> Result<QrCode, String> {
    if raw.trim().is_empty() {
        Err("Enter a URL or text to generate a QR code.".to_string())
    } else {
        QrCode::encode(raw)
    }
}

impl QrCodeModalState {
    pub fn new(initial_url: String) -> Self {
        let qr_result = encode_qr_input(&initial_url);
        Self {
            last_encoded_input: initial_url.clone(),
            url_input: initial_url,
            qr_result,
            copied_until: None,
            status_message: None,
        }
    }

    pub fn qr_code(&self) -> Option<&QrCode> {
        self.qr_result.as_ref().ok()
    }

    /// Renders the QR code modal and returns any user-triggered action.
    pub fn show(&mut self, ctx: &Context, colors: ChromeColors) -> QrModalAction {
        if self.url_input != self.last_encoded_input {
            self.last_encoded_input = self.url_input.clone();
            self.qr_result = encode_qr_input(&self.url_input);
        }

        let mut action = QrModalAction::None;
        let esc_pressed = ctx.input(|i| i.key_pressed(Key::Escape));

        Modal::new(Id::unique("astralis_qr_code_modal")).show(ctx, |ui| {
            ui.set_width(340.0);

            // Header row
            ui.horizontal(|ui| {
                icons::inline_icon(ui, Icon::QrCode, 18.0, colors.accent);
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Scan QR Code")
                        .strong()
                        .size(16.0)
                        .color(colors.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        13.0,
                        Vec2::new(26.0, 26.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Close (Esc)",
                    )
                    .clicked()
                    {
                        action = QrModalAction::Close;
                    }
                });
            });

            ui.add_space(10.0);

            // Centered QR matrix preview on crisp white quiet-zone card.
            ui.vertical_centered(|ui| match &self.qr_result {
                Ok(qr) => {
                    Frame::NONE
                        .fill(Color32::WHITE)
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(8))
                        .stroke(Stroke::new(1.0, colors.border))
                        .show(ui, |ui| {
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(220.0), Sense::hover());
                            qr.paint(ui.painter(), rect, Color32::BLACK, Color32::WHITE);
                        });
                }
                Err(err) => {
                    Frame::NONE
                        .fill(colors.input_bg)
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(egui::Margin::same(16))
                        .stroke(Stroke::new(1.0, colors.warning))
                        .show(ui, |ui| {
                            ui.label(RichText::new(err).color(colors.warning));
                        });
                }
            });

            ui.add_space(10.0);

            // Live editable URL field
            ui.label(
                RichText::new("URL or text")
                    .small()
                    .color(colors.text_secondary),
            );
            ui.add(
                TextEdit::singleline(&mut self.url_input)
                    .desired_width(f32::INFINITY)
                    .hint_text("Enter URL or text to encode…"),
            );

            // Inline confirmation / status banner
            if let Some(until) = self.copied_until {
                if Instant::now() < until {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        icons::inline_icon(ui, Icon::Check, 13.0, colors.success);
                        ui.label(RichText::new("Copied!").small().color(colors.success));
                    });
                } else {
                    self.copied_until = None;
                }
            }
            if let Some(ref msg) = self.status_message {
                ui.add_space(4.0);
                ui.label(RichText::new(msg).small().color(colors.text_secondary));
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            // Footer action buttons
            ui.horizontal(|ui| {
                if ui
                    .add(Button::new("Copy link").corner_radius(CornerRadius::same(8)))
                    .clicked()
                {
                    ctx.copy_text(self.url_input.clone());
                    self.copied_until = Some(Instant::now() + Duration::from_secs(2));
                }

                let download_enabled = self.qr_result.is_ok();
                if ui
                    .add_enabled(
                        download_enabled,
                        Button::new("Download PNG").corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                    && let Ok(ref qr) = self.qr_result
                {
                    match qr.to_png_bytes(8, 4) {
                        Ok(png_bytes) => {
                            let parsed = Url::parse(&self.url_input).ok();
                            let suggested_filename =
                                suggested_filename_for_page("qrcode", parsed.as_ref(), "png");
                            action = QrModalAction::SavePng {
                                suggested_filename,
                                png_bytes,
                            };
                        }
                        Err(err) => {
                            self.status_message = Some(err);
                        }
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(Button::new("Close").corner_radius(CornerRadius::same(8)))
                        .clicked()
                    {
                        action = QrModalAction::Close;
                    }
                });
            });
        });

        if esc_pressed && action == QrModalAction::None {
            action = QrModalAction::Close;
        }
        action
    }
}

// ---------------------------------------------------------------------------
// Share Modal
// ---------------------------------------------------------------------------

/// Action returned by [`ShareModalState::show`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareModalAction {
    None,
    Close,
    OpenQrCode(String),
}

/// Self-contained state for the "Share..." modal dialog.
pub struct ShareModalState {
    pub title: String,
    pub url: String,
    copied_feedback: Option<(String, Instant)>,
}

impl ShareModalState {
    pub fn new(title: String, url: String) -> Self {
        Self {
            title,
            url,
            copied_feedback: None,
        }
    }

    /// Formats the page as a Markdown link `[escaped_title](url)`.
    pub fn markdown_link(&self) -> String {
        let raw_title = if self.title.trim().is_empty() {
            self.url.as_str()
        } else {
            self.title.trim()
        };
        let escaped = raw_title
            .replace('\\', "\\\\")
            .replace('[', "\\[")
            .replace(']', "\\]");
        format!("[{escaped}]({})", self.url)
    }

    /// Formats the page as `Title\nURL` (or just `URL` if title is empty).
    pub fn title_and_url(&self) -> String {
        let trimmed = self.title.trim();
        if trimmed.is_empty() {
            self.url.clone()
        } else {
            format!("{trimmed}\n{}", self.url)
        }
    }

    /// Renders the Share modal and returns any user-triggered action.
    pub fn show(&mut self, ctx: &Context, colors: ChromeColors) -> ShareModalAction {
        let mut action = ShareModalAction::None;
        let esc_pressed = ctx.input(|i| i.key_pressed(Key::Escape));

        Modal::new(Id::unique("astralis_share_modal")).show(ctx, |ui| {
            ui.set_width(380.0);

            ui.horizontal(|ui| {
                icons::inline_icon(ui, Icon::Share, 17.0, colors.accent);
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Share this page")
                        .strong()
                        .size(16.0)
                        .color(colors.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        13.0,
                        Vec2::new(26.0, 26.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Close (Esc)",
                    )
                    .clicked()
                    {
                        action = ShareModalAction::Close;
                    }
                });
            });

            ui.add_space(10.0);

            // Page summary card
            Frame::NONE
                .fill(colors.input_bg)
                .stroke(Stroke::new(1.0, colors.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let display_title = if self.title.trim().is_empty() {
                        &self.url
                    } else {
                        self.title.trim()
                    };
                    ui.label(
                        RichText::new(display_title)
                            .strong()
                            .color(colors.text_primary),
                    );
                    ui.label(
                        RichText::new(&self.url)
                            .monospace()
                            .small()
                            .color(colors.text_muted),
                    );
                });

            ui.add_space(10.0);

            // Share action buttons
            let full_w = ui.available_width();
            if ui
                .add(
                    Button::new("Copy link")
                        .min_size(Vec2::new(full_w, 30.0))
                        .corner_radius(CornerRadius::same(8)),
                )
                .clicked()
            {
                ctx.copy_text(self.url.clone());
                self.copied_feedback = Some((
                    "Copied link!".to_string(),
                    Instant::now() + Duration::from_secs(2),
                ));
            }
            ui.add_space(4.0);
            if ui
                .add(
                    Button::new("Copy Markdown link")
                        .min_size(Vec2::new(full_w, 30.0))
                        .corner_radius(CornerRadius::same(8)),
                )
                .clicked()
            {
                ctx.copy_text(self.markdown_link());
                self.copied_feedback = Some((
                    "Copied Markdown link!".to_string(),
                    Instant::now() + Duration::from_secs(2),
                ));
            }
            ui.add_space(4.0);
            if ui
                .add(
                    Button::new("Copy title & URL")
                        .min_size(Vec2::new(full_w, 30.0))
                        .corner_radius(CornerRadius::same(8)),
                )
                .clicked()
            {
                ctx.copy_text(self.title_and_url());
                self.copied_feedback = Some((
                    "Copied title & URL!".to_string(),
                    Instant::now() + Duration::from_secs(2),
                ));
            }
            ui.add_space(4.0);
            if ui
                .add(
                    Button::new("Create QR Code…")
                        .min_size(Vec2::new(full_w, 30.0))
                        .corner_radius(CornerRadius::same(8)),
                )
                .clicked()
            {
                action = ShareModalAction::OpenQrCode(self.url.clone());
            }

            // Inline confirmation badge
            if let Some((ref label, until)) = self.copied_feedback {
                if Instant::now() < until {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        icons::inline_icon(ui, Icon::Check, 13.0, colors.success);
                        ui.label(RichText::new(label).small().color(colors.success));
                    });
                } else {
                    self.copied_feedback = None;
                }
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(Button::new("Close").corner_radius(CornerRadius::same(8)))
                    .clicked()
                {
                    action = ShareModalAction::Close;
                }
            });
        });

        if esc_pressed && action == ShareModalAction::None {
            action = ShareModalAction::Close;
        }
        action
    }
}

// ---------------------------------------------------------------------------
// Print Modal & Minimal Pure-Rust PDF 1.4 Encoder
// ---------------------------------------------------------------------------

/// Encodes an [`image::RgbaImage`] into a single-page PDF 1.4 document using baseline
/// JPEG (`/DCTDecode`) compression with exact ISO 32000-1 `xref` byte offsets.
pub fn encode_rgba_to_pdf(img: &image::RgbaImage) -> Result<Vec<u8>, String> {
    let width = img.width();
    let height = img.height();
    if width == 0 || height == 0 {
        return Err("Cannot encode empty image to PDF.".to_string());
    }

    // Alpha-composite onto white paper background into tightly packed RGB8.
    let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
    for px in img.pixels() {
        let a = u16::from(px[3]);
        let inv = 255 - a;
        let r = ((u16::from(px[0]) * a + 255 * inv) / 255) as u8;
        let g = ((u16::from(px[1]) * a + 255 * inv) / 255) as u8;
        let b = ((u16::from(px[2]) * a + 255 * inv) / 255) as u8;
        rgb.push(r);
        rgb.push(g);
        rgb.push(b);
    }

    let mut jpeg_bytes = Vec::new();
    JpegEncoder::new_with_quality(&mut jpeg_bytes, 90)
        .encode(&rgb, width, height, ExtendedColorType::Rgb8)
        .map_err(|e| format!("JPEG encoding failed: {e}"))?;

    // Standard US Letter page (portrait or landscape matching aspect ratio) with 36pt margin.
    let (page_w, page_h) = if width > height {
        (792.0_f32, 612.0_f32)
    } else {
        (612.0_f32, 792.0_f32)
    };
    let margin = 36.0_f32;
    let max_w = page_w - 2.0 * margin;
    let max_h = page_h - 2.0 * margin;
    let scale = (max_w / width as f32).min(max_h / height as f32);
    let draw_w = width as f32 * scale;
    let draw_h = height as f32 * scale;
    let draw_x = (page_w - draw_w) * 0.5;
    let draw_y = page_h - margin - draw_h;

    let content_stream =
        format!("q\n{draw_w:.2} 0 0 {draw_h:.2} {draw_x:.2} {draw_y:.2} cm\n/Im0 Do\nQ\n");

    let mut pdf: Vec<u8> = Vec::with_capacity(jpeg_bytes.len() + 1024);
    // PDF 1.4 header + binary comment hint (>127 bytes).
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets = [0usize; 6];

    // Obj 1: Catalog
    offsets[1] = pdf.len();
    pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

    // Obj 2: Pages
    offsets[2] = pdf.len();
    pdf.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");

    // Obj 3: Page
    offsets[3] = pdf.len();
    pdf.extend_from_slice(
        format!(
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w:.2} {page_h:.2}] \
             /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        )
        .as_bytes(),
    );

    // Obj 4: JPEG Image XObject
    offsets[4] = pdf.len();
    pdf.extend_from_slice(
        format!(
            "4 0 obj\n<< /Type /XObject /Subtype /Image /Width {width} /Height {height} \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {} >>\nstream\n",
            jpeg_bytes.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&jpeg_bytes);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    // Obj 5: Content stream
    offsets[5] = pdf.len();
    pdf.extend_from_slice(
        format!(
            "5 0 obj\n<< /Length {} >>\nstream\n{content_stream}endstream\nendobj\n",
            content_stream.len()
        )
        .as_bytes(),
    );

    // Cross-reference table (each entry strictly 20 bytes per ISO 32000-1 Section 7.5.4).
    let xref_offset = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    for &off in &offsets[1..] {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }

    pdf.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n")
            .as_bytes(),
    );

    Ok(pdf)
}

/// Injects `<base href="...">` inside `<head>` so saved printable HTML preserves relative assets.
pub fn inject_base_href_for_printable_html(html: &str, page_url: Option<&str>) -> String {
    let Some(raw_url) = page_url.filter(|u| u.starts_with("http://") || u.starts_with("https://"))
    else {
        return html.to_string();
    };
    let lower = html.to_ascii_lowercase();
    if lower.contains("<base ") {
        return html.to_string();
    }
    let escaped = raw_url
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let base_tag = format!(r#"<base href="{escaped}">"#);
    if let Some(head_pos) = lower.find("<head")
        && let Some(close_rel) = lower[head_pos..].find('>')
    {
        let insert_at = head_pos + close_rel + 1;
        let mut out = String::with_capacity(html.len() + base_tag.len() + 1);
        out.push_str(&html[..insert_at]);
        out.push('\n');
        out.push_str(&base_tag);
        out.push_str(&html[insert_at..]);
        return out;
    }
    format!("{base_tag}\n{html}")
}

/// Sends `pdf_bytes` to the system default printer on a background thread (`lp` on Unix,
/// PowerShell `Start-Process -Verb Print` on Windows) and invokes `on_done` with status.
pub fn print_pdf_to_default_printer(
    pdf_bytes: Vec<u8>,
    on_done: impl FnOnce(Result<String, String>) + Send + 'static,
) {
    let spawn_res = std::thread::Builder::new()
        .name("astralis-print".to_string())
        .spawn(move || {
            let tmp_path = std::env::temp_dir()
                .join(format!("astralis-print-{}.pdf", uuid::Uuid::new_v4()));
            if let Err(err) = std::fs::write(&tmp_path, &pdf_bytes) {
                on_done(Err(format!("Failed to write temporary PDF: {err}")));
                return;
            }

            #[cfg(unix)]
            let result = {
                let output = std::process::Command::new("lp").arg(&tmp_path).output();
                let _ = std::fs::remove_file(&tmp_path);
                match output {
                    Ok(out) if out.status.success() => {
                        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        if stdout.is_empty() {
                            Ok("Sent page to the default printer.".to_string())
                        } else {
                            Ok(stdout)
                        }
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        Err(if stderr.is_empty() {
                            "Printer command (`lp`) exited with an error.".to_string()
                        } else {
                            format!("Print failed: {stderr}")
                        })
                    }
                    Err(err) => Err(format!(
                        "Could not run `lp` ({err}). Use Save as PDF… instead."
                    )),
                }
            };

            #[cfg(windows)]
            let result = {
                let escaped = tmp_path.to_string_lossy().replace('\'', "''");
                let ps_cmd = format!("Start-Process -FilePath '{escaped}' -Verb Print -Wait");
                let output = std::process::Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-WindowStyle",
                        "Hidden",
                        "-Command",
                        &ps_cmd,
                    ])
                    .output();
                let _ = std::fs::remove_file(&tmp_path);
                match output {
                    Ok(out) if out.status.success() => {
                        Ok("Sent page to the default printer.".to_string())
                    }
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        Err(if stderr.is_empty() {
                            "Windows print command exited with an error.".to_string()
                        } else {
                            format!("Print failed: {stderr}")
                        })
                    }
                    Err(err) => Err(format!(
                        "Could not launch Windows printer ({err}). Use Save as PDF… instead."
                    )),
                }
            };

            #[cfg(not(any(unix, windows)))]
            let result = {
                let _ = std::fs::remove_file(&tmp_path);
                Err("Direct printing is unsupported on this platform. Use Save as PDF… instead."
                    .to_string())
            };

            on_done(result);
        });

    if let Err(err) = spawn_res {
        // Fallback: if thread spawn fails, we cannot call on_done (already moved), log error.
        log::warn!("Failed to spawn print worker thread: {err}");
    }
}

/// Action returned by [`PrintModalState::show`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrintModalAction {
    None,
    Close,
    SavePdf {
        suggested_filename: String,
        pdf_bytes: Vec<u8>,
    },
    SavePrintableHtml {
        suggested_filename: String,
        html: String,
    },
}

/// Self-contained state for the "Print..." modal dialog with live screenshot preview.
pub struct PrintModalState {
    pub title: String,
    pub url: Option<String>,
    pub screenshot: Option<image::RgbaImage>,
    pub page_html: Option<String>,
    preview_texture: Option<TextureHandle>,
    preview_uploaded: bool,
    pub status_message: Option<String>,
    pub is_error: bool,
    pub printing_in_progress: bool,
    print_tx: Sender<Result<String, String>>,
    print_rx: Receiver<Result<String, String>>,
}

impl PrintModalState {
    pub fn new(title: String, url: Option<String>) -> Self {
        let (print_tx, print_rx) = unbounded();
        Self {
            title,
            url,
            screenshot: None,
            page_html: None,
            preview_texture: None,
            preview_uploaded: false,
            status_message: None,
            is_error: false,
            printing_in_progress: false,
            print_tx,
            print_rx,
        }
    }

    pub fn set_screenshot(&mut self, img: image::RgbaImage) {
        self.screenshot = Some(img);
        self.preview_uploaded = false;
    }

    pub fn set_page_html(&mut self, html: String) {
        self.page_html = Some(html);
    }

    pub fn has_pending_events(&self) -> bool {
        !self.print_rx.is_empty()
    }

    /// Renders the Print preview modal and returns any user-triggered action.
    pub fn show(&mut self, ctx: &Context, colors: ChromeColors) -> PrintModalAction {
        while let Ok(res) = self.print_rx.try_recv() {
            self.printing_in_progress = false;
            match res {
                Ok(msg) => {
                    self.status_message = Some(msg);
                    self.is_error = false;
                }
                Err(err) => {
                    self.status_message = Some(err);
                    self.is_error = true;
                }
            }
        }

        if !self.preview_uploaded
            && let Some(ref img) = self.screenshot
        {
            let size = [img.width() as usize, img.height() as usize];
            let color_img = ColorImage::from_rgba_unmultiplied(size, img.as_raw());
            self.preview_texture = Some(ctx.load_texture(
                "astralis_print_preview",
                color_img,
                TextureOptions::LINEAR,
            ));
            self.preview_uploaded = true;
        }

        let mut action = PrintModalAction::None;
        let esc_pressed = ctx.input(|i| i.key_pressed(Key::Escape));

        Modal::new(Id::unique("astralis_print_modal")).show(ctx, |ui| {
            ui.set_width(520.0);

            ui.horizontal(|ui| {
                icons::inline_icon(ui, Icon::Print, 18.0, colors.accent);
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Print")
                        .strong()
                        .size(16.0)
                        .color(colors.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        13.0,
                        Vec2::new(26.0, 26.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Close (Esc)",
                    )
                    .clicked()
                    {
                        action = PrintModalAction::Close;
                    }
                });
            });

            if !self.title.trim().is_empty() {
                ui.label(
                    RichText::new(self.title.trim())
                        .small()
                        .color(colors.text_secondary),
                );
            }
            if let Some(ref url) = self.url {
                ui.label(RichText::new(url).monospace().small().color(colors.text_muted));
            }

            ui.add_space(10.0);

            // Live viewport preview card
            Frame::NONE
                .fill(colors.input_bg)
                .stroke(Stroke::new(1.0, colors.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        if let Some(ref tex) = self.preview_texture {
                            let tex_size = tex.resolution_vec2();
                            let max_w = 480.0_f32;
                            let max_h = 300.0_f32;
                            let scale = (max_w / tex_size.x.max(1.0))
                                .min(max_h / tex_size.y.max(1.0))
                                .min(1.0);
                            let draw_size = tex_size * scale;
                            ui.add(
                                egui::Image::from_texture(egui::load::SizedTexture::new(
                                    tex.id(),
                                    draw_size,
                                ))
                                .corner_radius(CornerRadius::same(4)),
                            );
                        } else {
                            ui.add_space(40.0);
                            ui.label(
                                RichText::new("Capturing page preview…")
                                    .color(colors.text_muted),
                            );
                            ui.add_space(40.0);
                        }
                    });
                });

            if let Some(ref msg) = self.status_message {
                ui.add_space(8.0);
                let col = if self.is_error {
                    colors.warning
                } else {
                    colors.success
                };
                ui.label(RichText::new(msg).small().color(col));
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            let parsed_url = self.url.as_deref().and_then(|u| Url::parse(u).ok());

            ui.horizontal_wrapped(|ui| {
                let has_shot = self.screenshot.is_some();
                if ui
                    .add_enabled(
                        has_shot,
                        Button::new("Save as PDF…").corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                    && let Some(ref img) = self.screenshot
                {
                    match encode_rgba_to_pdf(img) {
                        Ok(pdf_bytes) => {
                            let suggested_filename =
                                suggested_filename_for_page(&self.title, parsed_url.as_ref(), "pdf");
                            action = PrintModalAction::SavePdf {
                                suggested_filename,
                                pdf_bytes,
                            };
                        }
                        Err(err) => {
                            self.status_message = Some(err);
                            self.is_error = true;
                        }
                    }
                }

                let print_label = if self.printing_in_progress {
                    "Printing…"
                } else {
                    "Print to Default Printer"
                };
                if ui
                    .add_enabled(
                        has_shot && !self.printing_in_progress,
                        Button::new(print_label).corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                    && let Some(ref img) = self.screenshot
                {
                    match encode_rgba_to_pdf(img) {
                        Ok(pdf_bytes) => {
                            self.printing_in_progress = true;
                            self.status_message = Some("Sending PDF to default printer…".to_string());
                            self.is_error = false;
                            let tx = self.print_tx.clone();
                            let repaint_ctx = ctx.clone();
                            print_pdf_to_default_printer(pdf_bytes, move |res| {
                                let _ = tx.send(res);
                                repaint_ctx.request_repaint();
                            });
                        }
                        Err(err) => {
                            self.status_message = Some(err);
                            self.is_error = true;
                        }
                    }
                }

                if ui
                    .add_enabled(
                        self.page_html.is_some(),
                        Button::new("Save Printable HTML…").corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                    && let Some(ref raw_html) = self.page_html
                {
                    let html =
                        inject_base_href_for_printable_html(raw_html, self.url.as_deref());
                    let suggested_filename =
                        suggested_filename_for_page(&self.title, parsed_url.as_ref(), "html");
                    action = PrintModalAction::SavePrintableHtml {
                        suggested_filename,
                        html,
                    };
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(Button::new("Close").corner_radius(CornerRadius::same(8)))
                        .clicked()
                    {
                        action = PrintModalAction::Close;
                    }
                });
            });
        });

        if esc_pressed && action == PrintModalAction::None {
            action = PrintModalAction::Close;
        }
        action
    }
}

// ---------------------------------------------------------------------------
// Reading Mode JS Extractor & Structured JSON Parser
// ---------------------------------------------------------------------------

/// Returns an idempotent JavaScript snippet that scores the active page's primary
/// article container and serializes clean structured blocks as JSON for
/// [`parse_reader_document`].
pub fn build_reader_extract_script() -> &'static str {
    r##"(function() {
  "use strict";
  try {
    function cleanText(s) {
      return String(s || "").replace(/\s+/g, " ").trim();
    }
    function metaContent(sel) {
      var el = document.querySelector(sel);
      return el ? cleanText(el.getAttribute("content") || el.textContent) : "";
    }
    function isExcluded(el) {
      if (!el || el.nodeType !== 1) return true;
      var tag = el.tagName ? el.tagName.toUpperCase() : "";
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "NOSCRIPT" || tag === "NAV" ||
          tag === "HEADER" || tag === "FOOTER" || tag === "ASIDE" || tag === "FORM" ||
          tag === "SVG" || tag === "IFRAME" || tag === "TEMPLATE") {
        return true;
      }
      if (el.id === "__astralis_devtools_overlay") return true;
      if (el.hidden || el.getAttribute("aria-hidden") === "true") return true;
      try {
        var cs = window.getComputedStyle(el);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return true;
      } catch (_e) {}
      return false;
    }

    var url = String(location.href || "");
    var h1 = document.querySelector("article h1, main h1, h1");
    var title = metaContent('meta[property="og:title"]') ||
                (h1 ? cleanText(h1.textContent) : "") ||
                cleanText(document.title);
    var byline = metaContent('meta[name="author"]') ||
                 metaContent('[rel="author"]') ||
                 metaContent('.byline, .author, [itemprop="author"]');
    var siteName = metaContent('meta[property="og:site_name"]') ||
                   String(location.hostname || "");

    function scoreContainer(el) {
      if (!el || isExcluded(el)) return -1;
      var ps = el.querySelectorAll("p");
      var textLen = 0;
      for (var i = 0; i < ps.length; i++) {
        if (ps[i].closest("nav, header, footer, aside, form")) continue;
        var t = cleanText(ps[i].textContent);
        if (t.length >= 25) textLen += t.length;
      }
      if (textLen === 0) {
        textLen = Math.min(2000, cleanText(el.textContent).length * 0.4);
      }
      var links = el.querySelectorAll("a");
      var linkLen = 0;
      for (var j = 0; j < links.length; j++) {
        linkLen += cleanText(links[j].textContent).length;
      }
      var totalLen = Math.max(1, cleanText(el.textContent).length);
      var linkDensity = Math.min(1, linkLen / totalLen);
      var tag = el.tagName ? el.tagName.toUpperCase() : "";
      var bonus = (tag === "ARTICLE" ? 1.35 : (tag === "MAIN" || el.getAttribute("role") === "main") ? 1.2 : 1.0);
      return textLen * bonus * (1.0 - linkDensity * 0.75);
    }

    var candidates = [];
    var preferred = document.querySelectorAll("article, main, [role='main']");
    for (var p = 0; p < preferred.length; p++) candidates.push(preferred[p]);
    var generic = document.querySelectorAll("section, div");
    for (var g = 0; g < generic.length && candidates.length < 180; g++) {
      var cand = generic[g];
      if (cand.querySelectorAll("p").length >= 2) candidates.push(cand);
    }

    var bestEl = null;
    var bestScore = 0;
    for (var c = 0; c < candidates.length; c++) {
      var sc = scoreContainer(candidates[c]);
      if (sc > bestScore) {
        bestScore = sc;
        bestEl = candidates[c];
      }
    }
    if (!bestEl) bestEl = document.body || document.documentElement;

    var blocks = [];
    var MAX_BLOCKS = 400;
    var normalizedTitle = title.toLowerCase();

    function walk(node) {
      if (!node || blocks.length >= MAX_BLOCKS) return;
      if (node.nodeType !== 1 || isExcluded(node)) return;
      var tag = node.tagName.toUpperCase();

      if (/^H[1-6]$/.test(tag)) {
        var hText = cleanText(node.textContent);
        if (hText && !(tag === "H1" && hText.toLowerCase() === normalizedTitle)) {
          blocks.push({ kind: "heading", level: parseInt(tag.charAt(1), 10) || 2, text: hText });
        }
        return;
      }
      if (tag === "P") {
        var pText = cleanText(node.textContent);
        if (pText) blocks.push({ kind: "paragraph", text: pText });
        return;
      }
      if (tag === "BLOCKQUOTE") {
        var qText = cleanText(node.textContent);
        if (qText) blocks.push({ kind: "blockquote", text: qText });
        return;
      }
      if (tag === "PRE") {
        var cText = String(node.textContent || "").replace(/\r\n/g, "\n").trim();
        if (cText) blocks.push({ kind: "code", text: cText });
        return;
      }
      if (tag === "UL" || tag === "OL") {
        var items = [];
        var lis = node.children || [];
        for (var i = 0; i < lis.length; i++) {
          if (lis[i].tagName && lis[i].tagName.toUpperCase() === "LI") {
            var liText = cleanText(lis[i].textContent);
            if (liText) items.push(liText);
          }
        }
        if (items.length > 0) {
          blocks.push({ kind: "list", ordered: tag === "OL", items: items });
        }
        return;
      }
      if (tag === "IMG") {
        var rawSrc = node.currentSrc || node.getAttribute("src") || "";
        var nw = node.naturalWidth || 0;
        var nh = node.naturalHeight || 0;
        if (rawSrc && !(nw > 0 && nw < 48 && nh > 0 && nh < 48)) {
          try {
            var resolved = new URL(rawSrc, document.baseURI).href;
            blocks.push({ kind: "image", src: resolved, alt: cleanText(node.getAttribute("alt")) });
          } catch (_e) {}
        }
        return;
      }
      var kids = node.children || [];
      for (var k = 0; k < kids.length && blocks.length < MAX_BLOCKS; k++) {
        walk(kids[k]);
      }
    }

    if (bestEl) walk(bestEl);

    // Fallback: if container yielded no blocks, pull plain text paragraphs from body.
    if (blocks.length === 0 && document.body) {
      var fallbackText = cleanText(document.body.innerText || document.body.textContent);
      if (fallbackText) {
        blocks.push({ kind: "paragraph", text: fallbackText.slice(0, 8000) });
      }
    }

    return JSON.stringify({
      url: url,
      title: title,
      byline: byline || null,
      siteName: siteName || null,
      blocks: blocks
    });
  } catch (e) {
    return JSON.stringify({
      url: String(location.href || ""),
      title: String(document.title || ""),
      byline: null,
      siteName: null,
      blocks: []
    });
  }
})();"##
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawReaderPayload {
    #[serde(default)]
    url: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    byline: Option<String>,
    #[serde(default)]
    site_name: Option<String>,
    #[serde(default)]
    blocks: Vec<RawReaderBlock>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum RawReaderBlock {
    Heading {
        #[serde(default = "default_heading_level")]
        level: u8,
        #[serde(default)]
        text: String,
    },
    Paragraph {
        #[serde(default)]
        text: String,
    },
    Blockquote {
        #[serde(default)]
        text: String,
    },
    Code {
        #[serde(default)]
        text: String,
    },
    List {
        #[serde(default)]
        ordered: bool,
        #[serde(default)]
        items: Vec<String>,
    },
    Image {
        #[serde(default)]
        src: String,
        #[serde(default)]
        alt: String,
    },
}

fn default_heading_level() -> u8 {
    2
}

/// Parses the JSON string produced by [`build_reader_extract_script`] into a sanitized
/// [`ReaderDocument`] with estimated reading time. Never panics on malformed JSON.
pub fn parse_reader_document(
    json: &str,
    fallback_url: &str,
    fallback_title: &str,
) -> ReaderDocument {
    let parsed: Option<RawReaderPayload> = serde_json::from_str(json).ok();
    let Some(raw) = parsed else {
        return ReaderDocument {
            url: fallback_url.to_string(),
            title: if fallback_title.trim().is_empty() {
                fallback_url.to_string()
            } else {
                fallback_title.trim().to_string()
            },
            byline: None,
            site_name: Url::parse(fallback_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string)),
            reading_time_min: 1,
            blocks: Vec::new(),
        };
    };

    let url = if raw.url.trim().is_empty() {
        fallback_url.to_string()
    } else {
        raw.url.trim().to_string()
    };
    let title = if !raw.title.trim().is_empty() {
        raw.title.trim().to_string()
    } else if !fallback_title.trim().is_empty() {
        fallback_title.trim().to_string()
    } else {
        url.clone()
    };
    let byline = raw
        .byline
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let site_name = raw
        .site_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Url::parse(&url).ok().and_then(|u| u.host_str().map(str::to_string)));

    let mut word_count = title.split_whitespace().count();
    let mut blocks = Vec::with_capacity(raw.blocks.len());

    for blk in raw.blocks {
        match blk {
            RawReaderBlock::Heading { level, text } => {
                let t = text.trim().to_string();
                if !t.is_empty() {
                    word_count += t.split_whitespace().count();
                    blocks.push(ReaderBlock::Heading {
                        level: level.clamp(1, 6),
                        text: t,
                    });
                }
            }
            RawReaderBlock::Paragraph { text } => {
                let t = text.trim().to_string();
                if !t.is_empty() {
                    word_count += t.split_whitespace().count();
                    blocks.push(ReaderBlock::Paragraph(t));
                }
            }
            RawReaderBlock::Blockquote { text } => {
                let t = text.trim().to_string();
                if !t.is_empty() {
                    word_count += t.split_whitespace().count();
                    blocks.push(ReaderBlock::Blockquote(t));
                }
            }
            RawReaderBlock::Code { text } => {
                let t = text.trim_end().to_string();
                if !t.trim().is_empty() {
                    word_count += t.split_whitespace().count();
                    blocks.push(ReaderBlock::Code(t));
                }
            }
            RawReaderBlock::List { ordered, items } => {
                let clean_items: Vec<String> = items
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !clean_items.is_empty() {
                    for it in &clean_items {
                        word_count += it.split_whitespace().count();
                    }
                    blocks.push(ReaderBlock::List {
                        ordered,
                        items: clean_items,
                    });
                }
            }
            RawReaderBlock::Image { src, alt } => {
                let s = src.trim().to_string();
                if !s.is_empty() {
                    blocks.push(ReaderBlock::Image {
                        src: s,
                        alt: alt.trim().to_string(),
                    });
                }
            }
        }
    }

    let reading_time_min = ((word_count as f64 / 220.0).ceil() as u32).max(1);

    ReaderDocument {
        url,
        title,
        byline,
        site_name,
        reading_time_min,
        blocks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_1_4_encoder_produces_valid_header_xref_and_trailer() {
        let mut img = image::RgbaImage::new(64, 40);
        for (x, y, px) in img.enumerate_pixels_mut() {
            *px = image::Rgba([(x * 4) as u8, (y * 6) as u8, 200, 255]);
        }

        let pdf = encode_rgba_to_pdf(&img).expect("encode PDF");
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("/Filter /DCTDecode"));
        assert!(text.contains("/Width 64 /Height 40"));
        assert!(text.contains("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"));
        assert!(text.ends_with("%%EOF\n"));

        // Verify startxref points directly to "xref\n" and every object offset points to "<id> 0 obj".
        let startxref_pos = text.rfind("startxref\n").expect("startxref");
        let after = &text[startxref_pos + "startxref\n".len()..];
        let xref_offset: usize = after
            .lines()
            .next()
            .expect("offset line")
            .trim()
            .parse()
            .expect("numeric xref offset");
        assert_eq!(&pdf[xref_offset..xref_offset + 5], b"xref\n");

        // Everything from `xref_offset` to EOF is pure ASCII; slice directly from `pdf`.
        let xref_and_trailer = std::str::from_utf8(&pdf[xref_offset..]).expect("ASCII xref/trailer");
        let mut entry_lines = xref_and_trailer.lines().skip(3); // skip "xref", "0 6", "0000000000 65535 f "
        for obj_num in 1..=5 {
            let line = entry_lines.next().expect("xref entry");
            assert_eq!(line.len(), 19, "xref entry (minus LF) must be 19 bytes");
            let off: usize = line[..10].parse().expect("10-digit offset");
            let expected_hdr = format!("{obj_num} 0 obj\n");
            assert_eq!(
                &pdf[off..off + expected_hdr.len()],
                expected_hdr.as_bytes(),
                "xref offset mismatch for obj {obj_num}"
            );
        }

        // Reject zero-sized image cleanly.
        assert!(encode_rgba_to_pdf(&image::RgbaImage::new(0, 10)).is_err());
    }

    #[test]
    fn parses_reader_document_json_blocks_and_fallbacks() {
        let json = r#"{
            "url": "https://example.org/article",
            "title": "Understanding Servo",
            "byline": "Ada Lovelace",
            "siteName": "Example Tech",
            "blocks": [
                { "kind": "heading", "level": 2, "text": "Architecture" },
                { "kind": "paragraph", "text": "Servo renders modern web pages in Rust." },
                { "kind": "blockquote", "text": "Parallel layout is fast." },
                { "kind": "code", "text": "fn main() { println!(\"hi\"); }" },
                { "kind": "list", "ordered": true, "items": ["First", "", "Second"] },
                { "kind": "image", "src": "https://example.org/img.png", "alt": "Diagram" },
                { "kind": "paragraph", "text": "   " }
            ]
        }"#;
        let doc = parse_reader_document(json, "https://fallback.test", "Fallback Title");
        assert_eq!(doc.url, "https://example.org/article");
        assert_eq!(doc.title, "Understanding Servo");
        assert_eq!(doc.byline.as_deref(), Some("Ada Lovelace"));
        assert_eq!(doc.site_name.as_deref(), Some("Example Tech"));
        assert_eq!(doc.reading_time_min, 1);
        assert_eq!(doc.blocks.len(), 6);
        assert_eq!(
            doc.blocks[0],
            ReaderBlock::Heading {
                level: 2,
                text: "Architecture".into()
            }
        );
        assert_eq!(
            doc.blocks[4],
            ReaderBlock::List {
                ordered: true,
                items: vec!["First".into(), "Second".into()]
            }
        );

        // Malformed JSON falls back cleanly without panicking.
        let fallback = parse_reader_document("{not-json", "https://servo.org/a", "Servo Page");
        assert_eq!(fallback.url, "https://servo.org/a");
        assert_eq!(fallback.title, "Servo Page");
        assert_eq!(fallback.site_name.as_deref(), Some("servo.org"));
        assert!(fallback.blocks.is_empty());

        // Extractor script contains key markers.
        let script = build_reader_extract_script();
        assert!(script.contains("og:title"));
        assert!(script.contains("document.baseURI"));
    }

    #[test]
    fn context_menu_visibility_and_capabilities_rules_match_spec() {
        // HTTPS page: everything enabled.
        let https = Url::parse("https://servo.org/docs").unwrap();
        let caps_https = context_menu_capabilities(Some(&https));
        assert!(caps_https.can_reading_mode);
        assert!(caps_https.can_qr_code);
        assert!(caps_https.can_translate);
        assert!(caps_https.can_share);
        assert!(caps_https.can_view_source);
        assert!(caps_https.can_save_page);
        assert!(caps_https.can_print);
        assert!(caps_https.can_inspect);

        // Internal astralis:// page: reading mode, QR, translate, share disabled; source/inspect enabled.
        let internal = Url::parse("astralis://newtab").unwrap();
        let caps_int = context_menu_capabilities(Some(&internal));
        assert!(!caps_int.can_reading_mode);
        assert!(!caps_int.can_qr_code);
        assert!(!caps_int.can_translate);
        assert!(!caps_int.can_share);
        assert!(caps_int.can_view_source);
        assert!(caps_int.can_inspect);

        // file:// page: reading mode/QR/share enabled, Translate disabled (HTTP/HTTPS only).
        let file_url = Url::parse("file:///tmp/demo.html").unwrap();
        let caps_file = context_menu_capabilities(Some(&file_url));
        assert!(caps_file.can_reading_mode);
        assert!(caps_file.can_qr_code);
        assert!(caps_file.can_share);
        assert!(!caps_file.can_translate);

        // Context-aware section visibility:
        let link_img_info = ContextMenuElementInformation {
            flags: ContextMenuElementInformationFlags::Link
                | ContextMenuElementInformationFlags::Image,
            link_url: Some(https.clone()),
            image_url: Some(Url::parse("https://servo.org/logo.png").unwrap()),
        };
        let sec = context_menu_sections(&link_img_info);
        assert!(sec.show_link);
        assert!(sec.show_image);
        assert!(!sec.show_editable);
        assert!(!sec.show_selection_only);

        let edit_sel_info = ContextMenuElementInformation {
            flags: ContextMenuElementInformationFlags::EditableText
                | ContextMenuElementInformationFlags::Selection,
            link_url: None,
            image_url: None,
        };
        let sec_edit = context_menu_sections(&edit_sel_info);
        assert!(sec_edit.show_editable);
        assert!(!sec_edit.show_selection_only);

        let sel_only_info = ContextMenuElementInformation {
            flags: ContextMenuElementInformationFlags::Selection,
            link_url: None,
            image_url: None,
        };
        let sec_sel = context_menu_sections(&sel_only_info);
        assert!(!sec_sel.show_editable);
        assert!(sec_sel.show_selection_only);
    }

    #[test]
    fn helpers_and_modals_work_cleanly() {
        let page_url = Url::parse("https://example.com/news?a=1&b=2").unwrap();
        let translated = build_google_translate_url(&page_url).expect("translate URL");
        assert_eq!(translated.host_str(), Some("translate.google.com"));
        assert!(translated.as_str().contains("tl=en"));
        assert!(build_google_translate_url(&Url::parse("astralis://newtab").unwrap()).is_none());

        assert_eq!(
            suggested_filename_for_page("My Great Page!", Some(&page_url), "pdf"),
            "my-great-page.pdf"
        );
        assert_eq!(
            suggested_filename_for_image(&Url::parse("https://cdn.test/a/photo.webp?w=800").unwrap()),
            "photo.webp"
        );
        let data_url = Url::parse("data:image/png;base64,iVBORw0KGgo=").unwrap();
        assert_eq!(suggested_filename_for_image(&data_url), "image.png");
        assert_eq!(
            decode_data_url_bytes(&data_url).unwrap(),
            vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );

        let share = ShareModalState::new("Docs [v2]".into(), "https://servo.org".into());
        assert_eq!(share.markdown_link(), "[Docs \\[v2\\]](https://servo.org)");
        assert_eq!(share.title_and_url(), "Docs [v2]\nhttps://servo.org");

        let html_with_base = inject_base_href_for_printable_html(
            "<html><head><title>T</title></head><body>Hi</body></html>",
            Some("https://example.com/dir/"),
        );
        assert!(html_with_base.contains(r#"<base href="https://example.com/dir/">"#));

        // Headless egui smoke test of context menu + modals.
        let colors = astralis_theme::astralis_dark().chrome_colors(false);
        let ctx = Context::default();
        let page = ContextMenuPageState {
            url: Some(page_url),
            title: "Example".into(),
            is_private: false,
            can_go_back: true,
            can_go_forward: false,
        };
        let mut qr_modal = QrCodeModalState::new("https://example.com".into());
        let mut share_modal = ShareModalState::new("Example".into(), "https://example.com".into());
        let mut print_modal = PrintModalState::new("Example".into(), Some("https://example.com".into()));
        let info = ContextMenuElementInformation::default();

        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let (outcome, rect) = render_context_menu_from_info(
                ui.ctx(),
                &info,
                &[],
                pos2(40.0, 40.0),
                (40.0, 40.0),
                &page,
                colors,
            );
            assert_eq!(outcome, ContextMenuOutcome::None);
            assert!(rect.width() >= CONTEXT_MENU_WIDTH);
            assert_eq!(qr_modal.show(ui.ctx(), colors), QrModalAction::None);
            assert_eq!(share_modal.show(ui.ctx(), colors), ShareModalAction::None);
            assert_eq!(print_modal.show(ui.ctx(), colors), PrintModalAction::None);
        });
        assert!(!out.shapes.is_empty());
    }
}
