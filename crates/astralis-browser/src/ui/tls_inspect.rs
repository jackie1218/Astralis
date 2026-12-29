//! Fallback 1-shot TLS handshake inspector, Chrome-style Omnibox Security Popover,
//! and interactive X.509 Certificate Viewer modal.
//!
//! Live TLS metadata is captured directly from Servo's `rustls` connector via
//! `WebViewDelegate::notify_tls_security_info`. When a tab is served from HTTP cache
//! or restored without a fresh network fetch, [`spawn_tls_inspection`] performs a
//! lightweight TLS-only handshake (no HTTP request) on a background thread and wakes
//! the UI via Servo's [`EventLoopWaker`].

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use astralis_security::{ParsedCertificate, SecurityBadge, TlsConnectionInfo, parse_x509_chain};
use astralis_theme::ChromeColors;
use crossbeam_channel::Sender;
use egui::{
    Align, Align2, Button, Color32, Context, CornerRadius, FontId, Frame, Grid, Id, Key, Layout,
    Modal, Popup, PopupCloseBehavior, PopupKind, RectAlign, Response, RichText, ScrollArea, Sense,
    Shadow, Stroke, StrokeKind, Ui, Vec2, pos2,
};
use hyper_rustls::ConfigBuilderExt as _;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion};
use servo::EventLoopWaker;
use url::Url;

use crate::ui::icons::{self, Icon};

const TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TLS_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Result delivered by [`spawn_tls_inspection`] over a `crossbeam_channel`.
#[derive(Debug, Clone)]
pub struct TlsInspectResult {
    pub host: String,
    pub port: u16,
    pub outcome: Result<TlsConnectionInfo, String>,
}

/// Spawns a 1-shot background TLS handshake inspection for `(host, port)` and wakes the UI.
pub fn spawn_tls_inspection(
    host: String,
    port: u16,
    tx: Sender<TlsInspectResult>,
    waker: Option<Box<dyn EventLoopWaker>>,
) {
    let _ = thread::Builder::new()
        .name("astralis-tls-inspect".to_string())
        .spawn(move || {
            let outcome = inspect_tls_endpoint(&host, port);
            let _ = tx.send(TlsInspectResult {
                host,
                port,
                outcome,
            });
            if let Some(w) = waker {
                w.wake();
            }
        });
}

/// Performs a single TLS handshake (without sending any HTTP data) against `host:port`,
/// parses the peer X.509 certificate chain, and returns [`TlsConnectionInfo`].
pub fn inspect_tls_endpoint(host: &str, port: u16) -> Result<TlsConnectionInfo, String> {
    let host_trimmed = host.trim();
    if host_trimmed.is_empty() {
        return Err("Missing hostname for TLS inspection.".to_string());
    }

    crate::init_crypto();

    let addrs: Vec<_> = (host_trimmed, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host_trimmed}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No network addresses resolved for {host_trimmed}."));
    }

    let mut last_err = None;
    let mut tcp_stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, TLS_CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp_stream = Some(s);
                break;
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let mut stream = tcp_stream.ok_or_else(|| {
        let reason = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "connection refused".to_string());
        format!("Could not connect to {host_trimmed}:{port}: {reason}")
    })?;
    let _ = stream.set_read_timeout(Some(TLS_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(TLS_IO_TIMEOUT));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let base = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol configuration failed: {e}"))?;
    let mut config = match base.with_native_roots() {
        Ok(cfg) => cfg.with_no_client_auth(),
        Err(_) => ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol configuration failed: {e}"))?
            .with_webpki_roots()
            .with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let server_name = ServerName::try_from(host_trimmed.to_string())
        .map_err(|e| format!("Invalid TLS server name '{host_trimmed}': {e}"))?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("Failed to initialize TLS session: {e}"))?;

    while conn.is_handshaking() {
        conn.complete_io(&mut stream)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }

    let protocol_version = conn.protocol_version().map(format_protocol_version);
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    let kea_group = conn
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    let alpn = conn
        .alpn_protocol()
        .map(|proto| String::from_utf8_lossy(proto).into_owned());
    let used_ech = matches!(conn.ech_status(), rustls::client::EchStatus::Accepted);
    let der_chain: Vec<Vec<u8>> = conn
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
        .unwrap_or_default();
    let chain = parse_x509_chain(&der_chain);

    Ok(TlsConnectionInfo {
        protocol_version,
        cipher_suite,
        kea_group,
        alpn,
        hsts: false,
        used_ech,
        verified: true,
        chain,
    })
}

fn format_protocol_version(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::SSLv2 => "SSL 2.0".to_string(),
        ProtocolVersion::SSLv3 => "SSL 3.0".to_string(),
        ProtocolVersion::TLSv1_0 => "TLS 1.0".to_string(),
        ProtocolVersion::TLSv1_1 => "TLS 1.1".to_string(),
        ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
        ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
        ProtocolVersion::DTLSv1_0 => "DTLS 1.0".to_string(),
        ProtocolVersion::DTLSv1_2 => "DTLS 1.2".to_string(),
        ProtocolVersion::DTLSv1_3 => "DTLS 1.3".to_string(),
        other => format!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Omnibox Security Popover
// ---------------------------------------------------------------------------

/// Action triggered by user interaction inside the Omnibox Security Popover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityPopoverAction {
    None,
    OpenCertificateDetails,
    OpenShieldsDrawer,
}

/// Renders the Chrome-style Security Popover anchored beneath the Omnibox lock button.
///
/// Returns `(action, is_open_now)` so the caller can trigger fallback TLS inspection
/// when opened on an HTTPS page whose cached TLS metadata is missing.
#[allow(clippy::too_many_arguments)]
pub fn render_security_popover(
    sec_btn: &Response,
    popup_id: Id,
    url: Option<&Url>,
    badge: Option<&SecurityBadge>,
    tls_info: Option<&TlsConnectionInfo>,
    tab_blocked: u64,
    colors: ChromeColors,
) -> (SecurityPopoverAction, bool) {
    let mut action = SecurityPopoverAction::None;
    let mut close_popup = false;
    let mut rendered_open = false;

    let popover_frame = Frame::NONE
        .fill(colors.panel_bg)
        .stroke(Stroke::new(1.0, colors.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(12))
        .shadow(Shadow {
            offset: [0, 6],
            blur: 18,
            spread: 0,
            color: Color32::from_black_alpha(110),
        });

    let subtitle = security_subtitle(url, badge);
    let (status_icon, status_color, status_heading, status_body) = security_status_copy(badge, colors);
    let is_https_or_mixed = url.is_some_and(|u| u.scheme().eq_ignore_ascii_case("https"))
        || matches!(
            badge,
            Some(SecurityBadge::SecureHttps | SecurityBadge::MixedContent)
        );
    let issuer_hint = tls_info
        .and_then(TlsConnectionInfo::leaf)
        .and_then(|leaf| {
            leaf.issuer
                .organization
                .as_deref()
                .or(leaf.issuer.common_name.as_deref())
        })
        .map(str::to_string);

    Popup::from_toggle_button_response(sec_btn)
        .id(popup_id)
        .kind(PopupKind::Menu)
        .align(RectAlign::BOTTOM_START)
        .gap(6.0)
        .width(330.0)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .frame(popover_frame)
        .show(|ui| {
            rendered_open = true;
            ui.set_width(306.0);
            ui.spacing_mut().item_spacing.y = 8.0;

            // Header: circular Back icon + "Security" + muted hostname + right Close button.
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;

                let (back_rect, back_resp) =
                    ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
                let back_bg = if back_resp.hovered() || back_resp.is_pointer_button_down_on() {
                    colors.tab_hover_bg
                } else {
                    Color32::TRANSPARENT
                };
                if back_bg != Color32::TRANSPARENT {
                    ui.painter()
                        .circle_filled(back_rect.center(), 14.0, back_bg);
                }
                ui.painter().circle_stroke(
                    back_rect.center(),
                    13.0,
                    Stroke::new(1.25, colors.accent.lerp_to_gamma(colors.border, 0.35)),
                );
                icons::paint_icon(
                    ui.painter(),
                    back_rect.center(),
                    13.0,
                    Icon::Back,
                    colors.text_primary,
                );
                if back_resp.on_hover_text("Close").clicked() {
                    close_popup = true;
                }

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new("Security")
                            .strong()
                            .size(15.0)
                            .color(colors.text_primary),
                    );
                    ui.label(
                        RichText::new(truncate_str(&subtitle, 36))
                            .size(12.5)
                            .color(colors.text_secondary),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        12.5,
                        Vec2::splat(26.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Close",
                    )
                    .clicked()
                    {
                        close_popup = true;
                    }
                });
            });

            ui.separator();

            // Status section: vector icon + bold title + wrapped explanation.
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let (icon_rect, _) =
                    ui.allocate_exact_size(Vec2::new(22.0, 22.0), Sense::hover());
                icons::paint_icon(
                    ui.painter(),
                    pos2(icon_rect.center().x, icon_rect.center().y + 1.0),
                    17.0,
                    status_icon,
                    status_color,
                );

                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.label(
                        RichText::new(status_heading)
                            .strong()
                            .size(13.5)
                            .color(colors.text_primary),
                    );
                    ui.label(
                        RichText::new(status_body)
                            .size(12.5)
                            .color(colors.text_secondary),
                    );
                });
            });

            // Certificate details clickable row for HTTPS / MixedContent tabs.
            if is_https_or_mixed {
                ui.add_space(2.0);
                let row_h = if issuer_hint.is_some() { 42.0 } else { 34.0 };
                let (row_rect, row_resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h), Sense::click());
                if row_resp.hovered() || row_resp.is_pointer_button_down_on() {
                    ui.painter().rect_filled(
                        row_rect,
                        CornerRadius::same(8),
                        colors.tab_hover_bg,
                    );
                }

                let left_icon_center = pos2(row_rect.min.x + 15.0, row_rect.center().y);
                icons::paint_icon(
                    ui.painter(),
                    left_icon_center,
                    16.0,
                    Icon::Certificate,
                    colors.text_secondary,
                );

                let text_x = row_rect.min.x + 34.0;
                if let Some(ref issuer) = issuer_hint {
                    ui.painter().text(
                        pos2(text_x, row_rect.center().y - 7.0),
                        Align2::LEFT_CENTER,
                        "Certificate details",
                        FontId::proportional(13.5),
                        colors.text_primary,
                    );
                    ui.painter().text(
                        pos2(text_x, row_rect.center().y + 8.5),
                        Align2::LEFT_CENTER,
                        truncate_str(&format!("Issued by {issuer}"), 34),
                        FontId::proportional(11.0),
                        colors.text_muted,
                    );
                } else {
                    ui.painter().text(
                        pos2(text_x, row_rect.center().y),
                        Align2::LEFT_CENTER,
                        "Certificate details",
                        FontId::proportional(13.5),
                        colors.text_primary,
                    );
                }

                let ext_icon_center = pos2(row_rect.max.x - 14.0, row_rect.center().y);
                icons::paint_icon(
                    ui.painter(),
                    ext_icon_center,
                    14.5,
                    Icon::ExternalLink,
                    colors.text_muted,
                );

                if row_resp
                    .on_hover_text("View TLS connection and X.509 certificate chain")
                    .clicked()
                {
                    action = SecurityPopoverAction::OpenCertificateDetails;
                    close_popup = true;
                }
            }

            ui.separator();

            // Compact footer row opening Shields & Security drawer.
            let (footer_rect, footer_resp) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
            if footer_resp.hovered() || footer_resp.is_pointer_button_down_on() {
                ui.painter().rect_filled(
                    footer_rect,
                    CornerRadius::same(8),
                    colors.tab_hover_bg,
                );
            }
            icons::paint_icon(
                ui.painter(),
                pos2(footer_rect.min.x + 14.0, footer_rect.center().y),
                14.5,
                Icon::Shield,
                colors.text_secondary,
            );
            ui.painter().text(
                pos2(footer_rect.min.x + 32.0, footer_rect.center().y),
                Align2::LEFT_CENTER,
                "Shields & site settings",
                FontId::proportional(12.5),
                colors.text_primary,
            );
            let blocked_text = format!("{tab_blocked} blocked");
            ui.painter().text(
                pos2(footer_rect.max.x - 20.0, footer_rect.center().y),
                Align2::RIGHT_CENTER,
                blocked_text,
                FontId::proportional(11.5),
                colors.text_muted,
            );
            icons::paint_icon(
                ui.painter(),
                pos2(footer_rect.max.x - 10.0, footer_rect.center().y),
                11.0,
                Icon::ChevronRight,
                colors.text_muted,
            );
            if footer_resp.clicked() {
                action = SecurityPopoverAction::OpenShieldsDrawer;
                close_popup = true;
            }
        });

    if close_popup {
        Popup::close_id(&sec_btn.ctx, popup_id);
    }

    (action, rendered_open)
}

fn security_subtitle(url: Option<&Url>, badge: Option<&SecurityBadge>) -> String {
    if let Some(u) = url {
        if let Some(host) = u.host_str().filter(|h| !h.is_empty()) {
            return match u.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
        }
        if u.scheme().eq_ignore_ascii_case("file") {
            return "Local file".to_string();
        }
        if u.scheme().eq_ignore_ascii_case("astralis") {
            return u.as_str().to_string();
        }
    }
    match badge {
        Some(SecurityBadge::Internal) => "Astralis".to_string(),
        _ => "Current tab".to_string(),
    }
}

fn security_status_copy(
    badge: Option<&SecurityBadge>,
    colors: ChromeColors,
) -> (Icon, Color32, &'static str, String) {
    match badge {
        Some(SecurityBadge::SecureHttps) => (
            Icon::Lock,
            colors.success,
            "Connection is secure",
            "Your information (for example, passwords or credit card numbers) is private when it is sent to this site.".to_string(),
        ),
        Some(SecurityBadge::LocalSecure) => (
            Icon::Lock,
            colors.success,
            "Local secure context",
            "This page is served from a local secure context on this device (such as localhost or loopback).".to_string(),
        ),
        Some(SecurityBadge::MixedContent) => (
            Icon::Warning,
            colors.warning,
            "Connection is partially secure",
            "This HTTPS page attempted to load insecure HTTP resources. Astralis blocks active mixed content to protect your privacy.".to_string(),
        ),
        Some(SecurityBadge::InsecureHttp) => (
            Icon::LockOpen,
            colors.warning,
            "Connection is not secure",
            "You should not enter sensitive information on this site (for example, passwords or credit cards), because it could be intercepted on the network.".to_string(),
        ),
        Some(SecurityBadge::Internal) => (
            Icon::Sparkle,
            colors.accent,
            "Astralis internal page",
            "You are viewing a built-in Astralis page generated locally inside the browser.".to_string(),
        ),
        Some(SecurityBadge::Dangerous(reason)) => (
            Icon::Danger,
            colors.danger,
            "Dangerous connection",
            if reason.trim().is_empty() {
                "Astralis flagged this destination as potentially dangerous.".to_string()
            } else {
                reason.clone()
            },
        ),
        None => (
            Icon::Sparkle,
            colors.text_muted,
            "No active page",
            "Navigate to a website to inspect its connection security and TLS certificate.".to_string(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Certificate Viewer Modal
// ---------------------------------------------------------------------------

/// Self-contained state for the X.509 Certificate Viewer modal dialog.
pub struct CertViewerModalState {
    pub host: String,
    pub port: u16,
    pub url_display: String,
    pub tls_info: Option<TlsConnectionInfo>,
    pub loading: bool,
    pub error: Option<String>,
    pub selected_cert_index: usize,
    copied_feedback: Option<(String, Instant)>,
}

impl CertViewerModalState {
    pub fn new(
        host: String,
        port: u16,
        url_display: String,
        tls_info: Option<TlsConnectionInfo>,
    ) -> Self {
        let loading = tls_info.is_none();
        Self {
            host,
            port,
            url_display,
            tls_info,
            loading,
            error: None,
            selected_cert_index: 0,
            copied_feedback: None,
        }
    }

    pub fn apply_live_info(&mut self, info: TlsConnectionInfo) {
        self.loading = false;
        self.error = None;
        if self.selected_cert_index >= info.chain.len() {
            self.selected_cert_index = 0;
        }
        self.tls_info = Some(info);
    }

    pub fn apply_inspect_result(&mut self, res: Result<TlsConnectionInfo, String>) {
        self.loading = false;
        match res {
            Ok(info) => {
                self.error = None;
                if self.selected_cert_index >= info.chain.len() {
                    self.selected_cert_index = 0;
                }
                self.tls_info = Some(info);
            }
            Err(err) => {
                if self.tls_info.is_none() {
                    self.error = Some(err);
                }
            }
        }
    }

    /// Renders the Certificate Viewer modal. Returns `true` to remain open, `false` to close.
    pub fn show(&mut self, ctx: &Context, colors: ChromeColors) -> bool {
        let mut keep_open = true;
        let esc_pressed = ctx.input(|i| i.key_pressed(Key::Escape));

        Modal::new(Id::unique("astralis_cert_viewer_modal")).show(ctx, |ui| {
            ui.set_width(600.0);
            ui.spacing_mut().item_spacing.y = 8.0;

            // Header
            ui.horizontal(|ui| {
                icons::inline_icon(ui, Icon::Certificate, 18.0, colors.accent);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new("Certificate Viewer")
                            .strong()
                            .size(16.0)
                            .color(colors.text_primary),
                    );
                    let host_label = if self.port == 443 {
                        self.host.clone()
                    } else {
                        format!("{}:{}", self.host, self.port)
                    };
                    ui.label(
                        RichText::new(host_label)
                            .small()
                            .color(colors.text_secondary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        13.0,
                        Vec2::splat(26.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Close (Esc)",
                    )
                    .clicked()
                    {
                        keep_open = false;
                    }
                });
            });

            ui.separator();

            if self.loading && self.tls_info.is_none() {
                ui.add_space(28.0);
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Inspecting TLS certificate...")
                            .color(colors.text_secondary),
                    );
                });
                ui.add_space(28.0);
            } else if let Some(ref err) = self.error
                && self.tls_info.is_none()
            {
                Frame::NONE
                    .fill(colors.warning.gamma_multiply(0.14))
                    .stroke(Stroke::new(1.0, colors.warning))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            icons::inline_icon(ui, Icon::Warning, 16.0, colors.warning);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Unable to inspect TLS certificate")
                                        .strong()
                                        .color(colors.warning),
                                );
                                ui.label(
                                    RichText::new(err)
                                        .small()
                                        .color(colors.text_secondary),
                                );
                            });
                        });
                    });
            } else if let Some(ref info) = self.tls_info {
                render_tls_summary_bar(ui, info, colors);

                if info.chain.is_empty() {
                    Frame::NONE
                        .fill(colors.input_bg)
                        .stroke(Stroke::new(0.75, colors.border))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(12))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(
                                    "No peer certificates were reported for this connection.",
                                )
                                .color(colors.text_secondary),
                            );
                        });
                } else {
                    if self.selected_cert_index >= info.chain.len() {
                        self.selected_cert_index = 0;
                    }

                    // Certificate Chain Selector
                    ui.label(
                        RichText::new(format!("Certificate Hierarchy ({})", info.chain.len()))
                            .small()
                            .strong()
                            .color(colors.text_secondary),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        let chain_len = info.chain.len();
                        for (idx, cert) in info.chain.iter().enumerate() {
                            let role = if idx == 0 {
                                "Leaf"
                            } else if idx + 1 == chain_len && cert.is_ca {
                                "Root"
                            } else {
                                "Intermediate"
                            };
                            let label = format!(
                                "[{idx}] {role}: {}",
                                truncate_str(&cert.display_name(), 24)
                            );
                            let selected = self.selected_cert_index == idx;
                            let btn = Button::new(
                                RichText::new(label).small().color(if selected {
                                    colors.accent
                                } else {
                                    colors.text_primary
                                }),
                            )
                            .fill(if selected {
                                colors.accent.gamma_multiply(0.18)
                            } else {
                                colors.input_bg
                            })
                            .stroke(Stroke::new(
                                if selected { 1.25 } else { 0.75 },
                                if selected {
                                    colors.accent
                                } else {
                                    colors.border
                                },
                            ))
                            .corner_radius(CornerRadius::same(8));
                            if ui.add(btn).clicked() {
                                self.selected_cert_index = idx;
                            }
                        }
                    });

                    // Selected Certificate Details Grid
                    let selected_cert = &info.chain[self.selected_cert_index];
                    let mut copy_request: Option<(String, String)> = None;

                    ScrollArea::vertical()
                        .id_salt("astralis_cert_details_scroll")
                        .max_height(330.0)
                        .show(ui, |ui| {
                            render_certificate_details_grid(
                                ui,
                                selected_cert,
                                colors,
                                &mut copy_request,
                            );
                        });

                    if let Some((label, value)) = copy_request {
                        ctx.copy_text(value);
                        self.copied_feedback = Some((
                            format!("Copied {label}!"),
                            Instant::now() + Duration::from_secs(2),
                        ));
                    }
                }
            }

            // Inline copy feedback
            if let Some((ref msg, until)) = self.copied_feedback {
                if Instant::now() < until {
                    ui.horizontal(|ui| {
                        icons::inline_icon(ui, Icon::Check, 13.0, colors.success);
                        ui.label(RichText::new(msg).small().color(colors.success));
                    });
                } else {
                    self.copied_feedback = None;
                }
            }

            ui.separator();

            // Footer buttons ("Copy PEM" & "Close")
            ui.horizontal(|ui| {
                let selected_pem = self
                    .tls_info
                    .as_ref()
                    .and_then(|info| info.chain.get(self.selected_cert_index))
                    .map(ParsedCertificate::to_pem);
                if ui
                    .add_enabled(
                        selected_pem.is_some(),
                        Button::new("Copy PEM").corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                    && let Some(pem) = selected_pem
                {
                    ctx.copy_text(pem);
                    self.copied_feedback = Some((
                        "Copied PEM certificate!".to_string(),
                        Instant::now() + Duration::from_secs(2),
                    ));
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(Button::new("Close").corner_radius(CornerRadius::same(8)))
                        .clicked()
                    {
                        keep_open = false;
                    }
                });
            });
        });

        if esc_pressed {
            keep_open = false;
        }
        keep_open
    }
}

fn render_tls_summary_bar(ui: &mut Ui, info: &TlsConnectionInfo, colors: ChromeColors) {
    let leaf = info.leaf();
    let (status_label, status_color) = if let Some(c) = leaf {
        if c.is_expired {
            ("Expired", colors.danger)
        } else if c.not_yet_valid {
            ("Not yet valid", colors.warning)
        } else if info.verified {
            ("Valid", colors.success)
        } else {
            ("Unverified", colors.warning)
        }
    } else if info.verified {
        ("Verified", colors.success)
    } else {
        ("Unverified", colors.warning)
    };

    Frame::NONE
        .fill(colors.input_bg)
        .stroke(Stroke::new(0.75, colors.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);

                // Validity status pill
                Frame::NONE
                    .fill(status_color.gamma_multiply(0.18))
                    .stroke(Stroke::new(0.75, status_color))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::symmetric(8, 2))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(status_label)
                                .small()
                                .strong()
                                .color(status_color),
                        );
                    });

                summary_kv_chip(
                    ui,
                    "Protocol",
                    info.protocol_version.as_deref().unwrap_or("Unknown"),
                    colors,
                );
                if let Some(ref cipher) = info.cipher_suite {
                    summary_kv_chip(ui, "Cipher", cipher, colors);
                }
                if let Some(ref kea) = info.kea_group {
                    summary_kv_chip(ui, "Key Exchange", kea, colors);
                }
                if let Some(ref alpn) = info.alpn {
                    summary_kv_chip(ui, "ALPN", alpn, colors);
                }
                summary_kv_chip(
                    ui,
                    "HSTS",
                    if info.hsts { "Enabled" } else { "Not set" },
                    colors,
                );
                if info.used_ech {
                    summary_kv_chip(ui, "ECH", "Encrypted", colors);
                }
            });
        });
}

fn summary_kv_chip(ui: &mut Ui, key: &str, value: &str, colors: ChromeColors) {
    Frame::NONE
        .fill(colors.panel_bg)
        .stroke(Stroke::new(0.5, colors.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(RichText::new(format!("{key}:")).small().color(colors.text_muted));
                ui.label(
                    RichText::new(value)
                        .small()
                        .monospace()
                        .color(colors.text_primary),
                );
            });
        });
}

fn render_certificate_details_grid(
    ui: &mut Ui,
    cert: &ParsedCertificate,
    colors: ChromeColors,
    copy_request: &mut Option<(String, String)>,
) {
    section_heading(ui, "Issued To (Subject)", colors);
    Grid::new("astralis_cert_subject_grid")
        .num_columns(2)
        .striped(true)
        .min_col_width(150.0)
        .spacing(Vec2::new(12.0, 4.0))
        .show(ui, |ui| {
            cert_row(
                ui,
                "Common Name (CN)",
                cert.subject.common_name.as_deref().unwrap_or("—"),
                colors,
            );
            cert_row(
                ui,
                "Organization (O)",
                cert.subject.organization.as_deref().unwrap_or("—"),
                colors,
            );
            if let Some(ref ou) = cert.subject.organizational_unit {
                cert_row(ui, "Org. Unit (OU)", ou, colors);
            }
            if let Some(ref l) = cert.subject.locality {
                cert_row(ui, "Locality (L)", l, colors);
            }
            if let Some(ref st) = cert.subject.state {
                cert_row(ui, "State / Province (ST)", st, colors);
            }
            if let Some(ref c) = cert.subject.country {
                cert_row(ui, "Country (C)", c, colors);
            }
        });

    ui.add_space(6.0);
    section_heading(ui, "Subject Alternative Names (SANs)", colors);
    if cert.sans.is_empty() {
        ui.label(RichText::new("None").small().color(colors.text_muted));
    } else {
        let joined = cert.sans.join(", ");
        ui.label(
            RichText::new(joined)
                .small()
                .monospace()
                .color(colors.text_primary),
        );
    }

    ui.add_space(6.0);
    section_heading(ui, "Issued By (Issuer)", colors);
    Grid::new("astralis_cert_issuer_grid")
        .num_columns(2)
        .striped(true)
        .min_col_width(150.0)
        .spacing(Vec2::new(12.0, 4.0))
        .show(ui, |ui| {
            cert_row(
                ui,
                "Common Name (CN)",
                cert.issuer.common_name.as_deref().unwrap_or("—"),
                colors,
            );
            cert_row(
                ui,
                "Organization (O)",
                cert.issuer.organization.as_deref().unwrap_or("—"),
                colors,
            );
            if let Some(ref ou) = cert.issuer.organizational_unit {
                cert_row(ui, "Org. Unit (OU)", ou, colors);
            }
            if let Some(ref c) = cert.issuer.country {
                cert_row(ui, "Country (C)", c, colors);
            }
        });

    ui.add_space(6.0);
    section_heading(ui, "Validity Period", colors);
    Grid::new("astralis_cert_validity_grid")
        .num_columns(2)
        .striped(true)
        .min_col_width(150.0)
        .spacing(Vec2::new(12.0, 4.0))
        .show(ui, |ui| {
            cert_row(ui, "Issued On", &cert.not_before, colors);
            cert_row(ui, "Expires On", &cert.not_after, colors);
            let validity_status = if cert.is_expired {
                "Expired"
            } else if cert.not_yet_valid {
                "Not yet valid"
            } else {
                "Within validity window"
            };
            cert_row(ui, "Validity Status", validity_status, colors);
        });

    ui.add_space(6.0);
    section_heading(ui, "Public Key & Signature", colors);
    let pk_desc = match cert.public_key_bits {
        Some(bits) => format!("{} ({bits} bits)", cert.public_key_algorithm),
        None => cert.public_key_algorithm.clone(),
    };
    let ku_text = if cert.key_usage.is_empty() {
        "—".to_string()
    } else {
        cert.key_usage.join(", ")
    };
    let eku_text = if cert.ext_key_usage.is_empty() {
        "—".to_string()
    } else {
        cert.ext_key_usage.join(", ")
    };
    Grid::new("astralis_cert_pk_grid")
        .num_columns(2)
        .striped(true)
        .min_col_width(150.0)
        .spacing(Vec2::new(12.0, 4.0))
        .show(ui, |ui| {
            cert_row(ui, "Public Key", &pk_desc, colors);
            cert_row(ui, "Signature Algorithm", &cert.signature_algorithm, colors);
            cert_row(ui, "X.509 Version", &format!("v{}", cert.version), colors);
            cert_row_mono(ui, "Serial Number", &cert.serial_hex, colors);
            cert_row(
                ui,
                "Certificate Authority",
                if cert.is_ca { "Yes (CA)" } else { "No (End-Entity)" },
                colors,
            );
            cert_row(ui, "Key Usage", &ku_text, colors);
            cert_row(ui, "Extended Key Usage", &eku_text, colors);
            cert_row(
                ui,
                "Embedded SCT",
                if cert.has_embedded_sct {
                    "Present (Certificate Transparency)"
                } else {
                    "None"
                },
                colors,
            );
        });

    ui.add_space(6.0);
    section_heading(ui, "Fingerprints", colors);
    Grid::new("astralis_cert_fp_grid")
        .num_columns(2)
        .striped(true)
        .min_col_width(150.0)
        .spacing(Vec2::new(12.0, 4.0))
        .show(ui, |ui| {
            fingerprint_row(
                ui,
                "SHA-256 Fingerprint",
                &cert.sha256_fingerprint,
                colors,
                copy_request,
            );
            fingerprint_row(
                ui,
                "SHA-1 Fingerprint",
                &cert.sha1_fingerprint,
                colors,
                copy_request,
            );
        });
}

fn section_heading(ui: &mut Ui, title: &str, colors: ChromeColors) {
    ui.label(
        RichText::new(title)
            .strong()
            .size(12.5)
            .color(colors.accent),
    );
}

fn cert_row(ui: &mut Ui, key: &str, value: &str, colors: ChromeColors) {
    ui.label(RichText::new(key).small().color(colors.text_secondary));
    ui.label(RichText::new(value).small().color(colors.text_primary));
    ui.end_row();
}

fn cert_row_mono(ui: &mut Ui, key: &str, value: &str, colors: ChromeColors) {
    ui.label(RichText::new(key).small().color(colors.text_secondary));
    ui.label(
        RichText::new(value)
            .small()
            .monospace()
            .color(colors.text_primary),
    );
    ui.end_row();
}

fn fingerprint_row(
    ui: &mut Ui,
    label: &str,
    fingerprint: &str,
    colors: ChromeColors,
    copy_request: &mut Option<(String, String)>,
) {
    ui.label(RichText::new(label).small().color(colors.text_secondary));
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if icons::icon_button_with_tooltip(
            ui,
            Icon::Copy,
            13.0,
            Vec2::splat(22.0),
            colors.text_secondary,
            colors.tab_hover_bg,
            true,
            &format!("Copy {label}"),
        )
        .clicked()
        {
            *copy_request = Some((label.to_string(), fingerprint.to_string()));
        }
        ui.label(
            RichText::new(fingerprint)
                .small()
                .monospace()
                .color(colors.text_primary),
        );
    });
    ui.end_row();
}

fn truncate_str(input: &str, max_chars: usize) -> String {
    if input.chars().count() > max_chars {
        let s: String = input.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{s}…")
    } else {
        input.to_string()
    }
}

/// Helper for drawing a subtle circular hover ring around an icon (used by Omnibox security chip).
pub fn paint_security_pill_stroke(ui: &Ui, rect: egui::Rect, color: Color32) {
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(11),
        Stroke::new(0.75, color),
        StrokeKind::Inside,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use astralis_security::CertDistinguishedName;

    fn sample_tls_info() -> TlsConnectionInfo {
        TlsConnectionInfo {
            protocol_version: Some("TLS 1.3".to_string()),
            cipher_suite: Some("TLS13_AES_256_GCM_SHA384".to_string()),
            kea_group: Some("X25519".to_string()),
            alpn: Some("h2".to_string()),
            hsts: true,
            used_ech: false,
            verified: true,
            chain: vec![ParsedCertificate {
                version: 3,
                serial_hex: "01:AB:CD:EF".to_string(),
                signature_algorithm: "ECDSA-SHA256".to_string(),
                subject: CertDistinguishedName {
                    common_name: Some("browserbench.org".to_string()),
                    organization: Some("WebKit".to_string()),
                    organizational_unit: None,
                    country: Some("US".to_string()),
                    locality: None,
                    state: None,
                    full_dn: "CN=browserbench.org, O=WebKit, C=US".to_string(),
                },
                issuer: CertDistinguishedName {
                    common_name: Some("E5".to_string()),
                    organization: Some("Let's Encrypt".to_string()),
                    organizational_unit: None,
                    country: Some("US".to_string()),
                    locality: None,
                    state: None,
                    full_dn: "CN=E5, O=Let's Encrypt, C=US".to_string(),
                },
                sans: vec!["DNS:browserbench.org".to_string()],
                not_before: "2026-01-01 00:00:00 UTC".to_string(),
                not_after: "2026-12-31 23:59:59 UTC".to_string(),
                is_expired: false,
                not_yet_valid: false,
                public_key_algorithm: "ECDSA (P-256)".to_string(),
                public_key_bits: Some(256),
                is_ca: false,
                key_usage: vec!["Digital Signature".to_string()],
                ext_key_usage: vec!["TLS Web Server Authentication".to_string()],
                has_embedded_sct: true,
                sha256_fingerprint: "AA:BB:CC:DD".to_string(),
                sha1_fingerprint: "11:22:33:44".to_string(),
                raw_der: vec![0x30, 0x03, 0x01, 0x01, 0xFF],
            }],
        }
    }

    #[test]
    fn protocol_version_formatting_matches_servo() {
        assert_eq!(format_protocol_version(ProtocolVersion::TLSv1_3), "TLS 1.3");
        assert_eq!(format_protocol_version(ProtocolVersion::TLSv1_2), "TLS 1.2");
    }

    #[test]
    fn cert_viewer_modal_renders_loading_error_and_loaded_states() {
        let colors = astralis_theme::ThemeManager::new().chrome_colors(false);
        let ctx = Context::default();

        // Loading state
        let mut modal = CertViewerModalState::new(
            "browserbench.org".to_string(),
            443,
            "https://browserbench.org/".to_string(),
            None,
        );
        assert!(modal.loading);
        let _ = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert!(modal.show(ui.ctx(), colors));
        });

        // Error state
        modal.apply_inspect_result(Err("offline".to_string()));
        assert!(!modal.loading);
        assert_eq!(modal.error.as_deref(), Some("offline"));
        let _ = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert!(modal.show(ui.ctx(), colors));
        });

        // Loaded state
        modal.apply_live_info(sample_tls_info());
        assert!(modal.error.is_none());
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert!(modal.show(ui.ctx(), colors));
        });
        assert!(!out.shapes.is_empty());
    }
}
