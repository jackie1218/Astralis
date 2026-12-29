//! Automated First-Run Setup Wizard & Standalone Multi-Browser Importer modal.
//!
//! Runs browser discovery and profile imports asynchronously on background threads so the
//! desktop `winit`/`egui` UI never blocks, waking the event loop via Servo's [`EventLoopWaker`]
//! the instant background work completes.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::thread;

use astralis_security::HttpsMode;
use astralis_theme::ChromeColors;
use astralis_vault::{ImportOptions, ImportReport};
use crossbeam_channel::{Receiver, unbounded};
use egui::{
    Align, Align2, Button, Color32, CornerRadius, FontId, Frame, Id, Key, Layout, Modal, RichText,
    ScrollArea, Sense, Stroke, TextEdit, Vec2, pos2,
};
use servo::EventLoopWaker;

use crate::browser_import::{
    BrowserImportSummary, DetectedBrowserProfile, DiscoveryResult, ProfileImportSelection,
    discover_installed_browsers, import_selected_profiles,
};
use crate::engine::BrowserEngine;
use crate::profile::BrowserProfile;
use crate::ui::file_dialog::{FileDialogOutcome, FileDialogRequest};
use crate::ui::icons::{self, Icon};

/// Active step inside the First-Run Setup Wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstRunStep {
    Import,
    AppearancePrivacy,
}

/// Side-effects requested by a single [`FirstRunWizardState::render`] frame.
#[derive(Debug, Default)]
pub struct FirstRunRenderOutcome {
    pub keep_open: bool,
    pub file_dialog: Option<FileDialogRequest>,
    pub invalidate_bookmarks: bool,
    pub invalidate_vault: bool,
    pub invalidate_theme: bool,
    pub reload_internal_pages: bool,
}

/// Side-effects produced when handling a native file dialog result inside the wizard.
#[derive(Debug, Default, Clone, Copy)]
pub struct FirstRunFileImportEffect {
    pub invalidate_bookmarks: bool,
    pub invalidate_vault: bool,
    pub reload_internal_pages: bool,
}

#[derive(Debug, Clone)]
struct SelectableProfile {
    profile: DetectedBrowserProfile,
    selected: bool,
    selection: ProfileImportSelection,
}

/// Interactive state for the First-Run Setup Wizard (2-step) and standalone Browser Importer (1-step).
pub struct FirstRunWizardState {
    is_initial_setup: bool,
    step: FirstRunStep,
    discovering: bool,
    discovery_rx: Option<Receiver<DiscoveryResult>>,
    profiles: Vec<SelectableProfile>,
    safari_fda_blocked: bool,
    importing: bool,
    import_rx: Option<Receiver<BrowserImportSummary>>,
    import_summary: Option<BrowserImportSummary>,
    any_data_imported: bool,
    file_import_status: Option<String>,
    file_import_is_error: bool,
    show_manual_file_path: bool,
    manual_file_path: String,
    waker: Option<Box<dyn EventLoopWaker>>,
}

impl FirstRunWizardState {
    /// Creates a new wizard state and immediately begins background discovery of local browsers.
    pub fn new(
        profile: Arc<BrowserProfile>,
        is_initial_setup: bool,
        waker: Option<Box<dyn EventLoopWaker>>,
    ) -> Self {
        let mut state = Self {
            is_initial_setup,
            step: FirstRunStep::Import,
            discovering: false,
            discovery_rx: None,
            profiles: Vec::new(),
            safari_fda_blocked: false,
            importing: false,
            import_rx: None,
            import_summary: None,
            any_data_imported: false,
            file_import_status: None,
            file_import_is_error: false,
            show_manual_file_path: false,
            manual_file_path: String::new(),
            waker,
        };
        state.start_discovery(profile);
        state
    }

    /// Returns `true` while background browser discovery or import is actively running.
    pub fn is_busy(&self) -> bool {
        self.discovering || self.importing
    }

    /// Returns `true` when an unread background discovery or import result is ready to process.
    pub fn has_pending_results(&self) -> bool {
        self.discovery_rx.as_ref().is_some_and(|rx| !rx.is_empty())
            || self.import_rx.as_ref().is_some_and(|rx| !rx.is_empty())
    }

    /// Starts (or restarts) passive background discovery of local browser profiles.
    fn start_discovery(&mut self, profile: Arc<BrowserProfile>) {
        self.discovering = true;
        let scratch = profile.temp.dir().map(Path::to_path_buf);
        let (tx, rx) = unbounded();
        self.discovery_rx = Some(rx);
        let waker = self.waker.as_ref().map(|w| w.clone_box());
        let _ = thread::Builder::new()
            .name("astralis-browser-discover".to_string())
            .spawn(move || {
                let res = discover_installed_browsers(scratch.as_deref());
                let _ = tx.send(res);
                if let Some(w) = waker {
                    w.wake();
                }
            });
    }

    /// Spawns background import for all currently selected external browser profiles.
    fn start_import(&mut self, profile: Arc<BrowserProfile>) {
        let selected: Vec<(DetectedBrowserProfile, ProfileImportSelection)> = self
            .profiles
            .iter()
            .filter(|p| p.selected)
            .map(|p| (p.profile.clone(), p.selection))
            .collect();
        if selected.is_empty() {
            return;
        }

        self.importing = true;
        self.import_summary = None;
        let (tx, rx) = unbounded();
        self.import_rx = Some(rx);
        let waker = self.waker.as_ref().map(|w| w.clone_box());

        let _ = thread::Builder::new()
            .name("astralis-browser-import".to_string())
            .spawn(move || {
                let refs: Vec<(&DetectedBrowserProfile, ProfileImportSelection)> =
                    selected.iter().map(|(p, s)| (p, *s)).collect();
                let summary = import_selected_profiles(&profile, &refs);
                let _ = tx.send(summary);
                if let Some(w) = waker {
                    w.wake();
                }
            });
    }

    /// Applies the result of a native file picker (`FileDialogKind::FirstRunImportFile`).
    pub fn handle_file_dialog_outcome(
        &mut self,
        outcome: FileDialogOutcome,
        profile: &BrowserProfile,
    ) -> FirstRunFileImportEffect {
        match outcome {
            FileDialogOutcome::Selected(path) => self.import_single_file(&path, profile),
            FileDialogOutcome::Cancelled => FirstRunFileImportEffect::default(),
            FileDialogOutcome::Unavailable(msg) => {
                self.file_import_status = Some(msg);
                self.file_import_is_error = true;
                self.show_manual_file_path = true;
                FirstRunFileImportEffect::default()
            }
        }
    }

    fn import_single_file(
        &mut self,
        path: &Path,
        profile: &BrowserProfile,
    ) -> FirstRunFileImportEffect {
        let mut effect = FirstRunFileImportEffect::default();
        let display_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("selected file");
        let is_html = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"));

        if is_html {
            match fs::read_to_string(path)
                .map_err(|e| anyhow::anyhow!(e))
                .and_then(|html| profile.import_bookmarks_html(&html))
            {
                Ok(count) => {
                    self.file_import_is_error = false;
                    self.file_import_status = Some(format!(
                        "Imported {count} bookmark(s) from '{display_name}'."
                    ));
                    if count > 0 {
                        self.any_data_imported = true;
                        effect.invalidate_bookmarks = true;
                        effect.reload_internal_pages = true;
                    }
                }
                Err(err) => {
                    self.file_import_is_error = true;
                    self.file_import_status = Some(format!("Bookmarks HTML import failed: {err}"));
                }
            }
        } else {
            match profile.import_passwords_from_file(path, &ImportOptions::default()) {
                Ok(rep) => {
                    self.file_import_is_error =
                        rep.failed > 0 && rep.imported == 0 && rep.updated == 0;
                    self.file_import_status =
                        Some(format_password_import_status(display_name, &rep));
                    if rep.imported > 0 || rep.updated > 0 {
                        self.any_data_imported = true;
                        effect.invalidate_vault = true;
                        effect.reload_internal_pages = true;
                    }
                }
                Err(err) => {
                    self.file_import_is_error = true;
                    self.file_import_status = Some(format!("Password import failed: {err}"));
                }
            }
        }

        effect
    }

    fn poll_channels(&mut self, outcome: &mut FirstRunRenderOutcome) {
        if let Some(discovery) = self.discovery_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.discovering = false;
            self.discovery_rx = None;
            self.safari_fda_blocked = discovery.safari_fda_blocked;
            self.profiles = discovery
                .profiles
                .into_iter()
                .enumerate()
                .map(|(idx, prof)| {
                    let selection = ProfileImportSelection {
                        import_bookmarks: prof.bookmarks_path.is_some(),
                        import_history: prof.history_path.is_some(),
                        import_passwords: !prof.logins_paths.is_empty(),
                    };
                    SelectableProfile {
                        profile: prof,
                        selected: idx == 0,
                        selection,
                    }
                })
                .collect();
        }

        if let Some(summary) = self.import_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.importing = false;
            self.import_rx = None;
            if summary.total_imported() > 0 {
                self.any_data_imported = true;
                outcome.invalidate_bookmarks = true;
                outcome.invalidate_vault = true;
                outcome.reload_internal_pages = true;
            }
            self.import_summary = Some(summary);
        }
    }

    /// Renders the centered First-Run / Browser Importer modal and returns requested chrome effects.
    pub fn render(
        &mut self,
        ctx: &egui::Context,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
        file_dialog_busy: bool,
    ) -> FirstRunRenderOutcome {
        let mut outcome = FirstRunRenderOutcome {
            keep_open: true,
            ..Default::default()
        };
        self.poll_channels(&mut outcome);

        let mut finish_setup = false;
        let mut close_now = false;
        let mut start_import_now = false;
        let mut rescan_now = false;
        let mut manual_import_path: Option<PathBuf> = None;

        Modal::new(Id::unique("astralis_first_run_modal")).show(ctx, |ui| {
            ui.set_min_width(520.0);
            ui.set_max_width(600.0);
            ui.spacing_mut().item_spacing.y = 8.0;

            // --- Modal Header ---
            ui.horizontal(|ui| {
                let (header_icon, heading) = if self.is_initial_setup {
                    (Icon::Sparkle, "Welcome to Astralis")
                } else {
                    (Icon::Import, "Import from Another Browser")
                };
                icons::inline_icon(ui, header_icon, 18.0, colors.accent);
                ui.heading(RichText::new(heading).color(colors.text_primary));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.is_initial_setup {
                        let step_label = match self.step {
                            FirstRunStep::Import => "Step 1 of 2 · Import Data",
                            FirstRunStep::AppearancePrivacy => "Step 2 of 2 · Appearance & Privacy",
                        };
                        Frame::NONE
                            .fill(colors.accent.gamma_multiply(0.18))
                            .stroke(Stroke::new(0.75, colors.accent))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(8, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(step_label)
                                        .small()
                                        .strong()
                                        .color(colors.accent),
                                );
                            });
                    }
                });
            });

            match self.step {
                FirstRunStep::Import => {
                    self.render_import_step(
                        ui,
                        colors,
                        file_dialog_busy,
                        &mut outcome,
                        &mut start_import_now,
                        &mut rescan_now,
                        &mut manual_import_path,
                        &mut close_now,
                        &mut finish_setup,
                    );
                }
                FirstRunStep::AppearancePrivacy => {
                    self.render_appearance_privacy_step(
                        ui,
                        engine,
                        colors,
                        &mut outcome,
                        &mut finish_setup,
                    );
                }
            }

            if !self.importing && ui.input(|i| i.key_pressed(Key::Escape)) {
                if self.is_initial_setup {
                    finish_setup = true;
                } else {
                    close_now = true;
                }
            }
        });

        if rescan_now {
            self.start_discovery(Arc::clone(&engine.profile));
        }
        if start_import_now {
            self.start_import(Arc::clone(&engine.profile));
        }
        if let Some(path) = manual_import_path {
            let eff = self.import_single_file(&path, &engine.profile);
            outcome.invalidate_bookmarks |= eff.invalidate_bookmarks;
            outcome.invalidate_vault |= eff.invalidate_vault;
            outcome.reload_internal_pages |= eff.reload_internal_pages;
        }
        if finish_setup {
            let _ = engine.profile.set_first_run_completed(true);
            outcome.invalidate_bookmarks = true;
            outcome.invalidate_vault = true;
            outcome.invalidate_theme = true;
            outcome.reload_internal_pages = true;
            outcome.keep_open = false;
        } else if close_now {
            if self.any_data_imported {
                outcome.invalidate_bookmarks = true;
                outcome.invalidate_vault = true;
                outcome.reload_internal_pages = true;
            }
            outcome.keep_open = false;
        }

        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn render_import_step(
        &mut self,
        ui: &mut egui::Ui,
        colors: ChromeColors,
        file_dialog_busy: bool,
        outcome: &mut FirstRunRenderOutcome,
        start_import_now: &mut bool,
        rescan_now: &mut bool,
        manual_import_path: &mut Option<PathBuf>,
        close_now: &mut bool,
        finish_setup: &mut bool,
    ) {
        ui.label(
            RichText::new(
                "Bring your bookmarks, browsing history (for Top Sites on New Tab), and saved \
                 passwords into Astralis's encrypted local storage. Everything stays 100% on your device.",
            )
            .small()
            .color(colors.text_secondary),
        );

        ui.separator();

        if self.discovering {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    "Scanning installed browsers (Chrome, Edge, Brave, Chromium, Firefox, Safari)…",
                );
            });
        } else if self.profiles.is_empty() {
            Frame::NONE
                .fill(colors.input_bg)
                .stroke(Stroke::new(0.75, colors.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("No local browser profiles were detected automatically.")
                            .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "You can still import a Chrome/Edge/Brave/Firefox/Safari password CSV, \
                             .avault backup, or Netscape Bookmarks HTML file in one click below.",
                        )
                        .small()
                        .color(colors.text_secondary),
                    );
                });
        } else {
            ui.label(
                RichText::new(format!(
                    "Detected browser profiles ({}):",
                    self.profiles.len()
                ))
                .strong(),
            );
            ScrollArea::vertical()
                .id_salt("astralis_first_run_profiles_scroll")
                .max_height(220.0)
                .show(ui, |ui| {
                    for entry in &mut self.profiles {
                        let card_stroke = if entry.selected {
                            Stroke::new(1.0, colors.accent)
                        } else {
                            Stroke::new(0.75, colors.border)
                        };
                        Frame::NONE
                            .fill(colors.input_bg)
                            .stroke(card_stroke)
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::same(8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add_enabled(
                                        !self.importing,
                                        egui::Checkbox::new(
                                            &mut entry.selected,
                                            RichText::new(entry.profile.display_title()).strong(),
                                        ),
                                    );
                                    if entry.profile.is_default {
                                        ui.label(
                                            RichText::new("Default").small().color(colors.accent),
                                        );
                                    }
                                    if let Some(ref email) = entry.profile.account_email {
                                        ui.label(
                                            RichText::new(email).small().color(colors.text_muted),
                                        );
                                    }
                                });

                                let mut parts = Vec::new();
                                if let Some(n) = entry.profile.bookmarks_count {
                                    parts.push(format!("{n} bookmarks"));
                                }
                                if let Some(n) = entry.profile.history_count {
                                    parts.push(format!("{n} history"));
                                }
                                if let Some(n) = entry.profile.passwords_count {
                                    parts.push(format!("{n} passwords"));
                                }
                                if !parts.is_empty() {
                                    ui.label(
                                        RichText::new(parts.join(" · "))
                                            .small()
                                            .color(colors.text_secondary),
                                    );
                                }

                                if entry.selected {
                                    ui.horizontal_wrapped(|ui| {
                                        let has_bm = entry.profile.bookmarks_path.is_some();
                                        let has_hist = entry.profile.history_path.is_some();
                                        let has_pw = !entry.profile.logins_paths.is_empty();
                                        ui.add_enabled(
                                            has_bm && !self.importing,
                                            egui::Checkbox::new(
                                                &mut entry.selection.import_bookmarks,
                                                "Bookmarks",
                                            ),
                                        );
                                        ui.add_enabled(
                                            has_hist && !self.importing,
                                            egui::Checkbox::new(
                                                &mut entry.selection.import_history,
                                                "History & Top Sites",
                                            ),
                                        );
                                        ui.add_enabled(
                                            has_pw && !self.importing,
                                            egui::Checkbox::new(
                                                &mut entry.selection.import_passwords,
                                                "Passwords",
                                            ),
                                        );
                                    });
                                }

                                if let Some(ref note) = entry.profile.passwords_note {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        icons::inline_icon(ui, Icon::Info, 12.0, colors.text_muted);
                                        ui.label(
                                            RichText::new(note)
                                                .small()
                                                .color(colors.text_muted),
                                        );
                                    });
                                }
                            });
                    }
                });
        }

        // Primary Import Actions Row
        let any_selected = self.profiles.iter().any(|p| {
            p.selected
                && (p.selection.import_bookmarks
                    || p.selection.import_history
                    || p.selection.import_passwords)
        });
        ui.horizontal_wrapped(|ui| {
            if self.importing {
                ui.spinner();
                ui.label("Importing selected browser data…");
            } else {
                let import_btn =
                    Button::new(RichText::new("Import Selected").color(Color32::WHITE))
                        .fill(colors.accent)
                        .corner_radius(CornerRadius::same(8));
                if ui
                    .add_enabled(!self.discovering && any_selected, import_btn)
                    .clicked()
                {
                    *start_import_now = true;
                }
            }

            if ui
                .add_enabled(
                    !self.importing && !file_dialog_busy,
                    Button::new("Import Chrome CSV / File…").corner_radius(CornerRadius::same(8)),
                )
                .on_hover_text(
                    "Choose a Chrome/Edge/Brave/Firefox/Safari password CSV, JSON, .avault backup, \
                     Chromium Login Data, or Netscape Bookmarks HTML file",
                )
                .clicked()
            {
                outcome.file_dialog = Some(FileDialogRequest::first_run_import_file());
            }

            let rescan_enabled = !self.discovering && !self.importing;
            let rescan_text = if rescan_enabled {
                colors.text_primary
            } else {
                colors.text_muted.gamma_multiply(0.5)
            };
            if ui
                .add_enabled_ui(rescan_enabled, |ui| {
                    icons::icon_text_button(
                        ui,
                        Icon::Reload,
                        13.0,
                        "Rescan",
                        rescan_text,
                        rescan_text,
                        colors.input_bg,
                        colors.tab_hover_bg,
                        8,
                    )
                })
                .inner
                .clicked()
            {
                *rescan_now = true;
            }
        });

        // Collapsible manual path fallback (auto-expands if OS file dialog is unavailable).
        let toggle_icon = if self.show_manual_file_path {
            Icon::ChevronDown
        } else {
            Icon::ChevronRight
        };
        if icons::icon_text_button(
            ui,
            toggle_icon,
            11.0,
            "Manual file path…",
            colors.text_secondary,
            colors.text_muted,
            Color32::TRANSPARENT,
            colors.tab_hover_bg,
            6,
        )
        .clicked()
        {
            self.show_manual_file_path = !self.show_manual_file_path;
        }
        if self.show_manual_file_path {
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.manual_file_path)
                        .desired_width(360.0)
                        .hint_text("/path/to/passwords.csv or bookmarks.html"),
                );
                if ui
                    .add_enabled(
                        !self.importing && !self.manual_file_path.trim().is_empty(),
                        Button::new("Import File"),
                    )
                    .clicked()
                {
                    *manual_import_path = Some(PathBuf::from(self.manual_file_path.trim()));
                }
            });
        }

        // Inline direct file import status
        if let Some(ref status) = self.file_import_status {
            let color = if self.file_import_is_error {
                colors.warning
            } else {
                colors.success
            };
            ui.label(RichText::new(status).small().color(color));
        }

        // Structured summary after automatic browser import
        if let Some(ref summary) = self.import_summary {
            let has_password_issues = summary.passwords_locked_app_bound > 0
                || summary.passwords_locked_keyring > 0
                || summary.passwords_failed > 0;
            let finished_with_issues = summary.total_imported() == 0 && has_password_issues;
            let (banner_color, banner_icon, banner_title) = if finished_with_issues {
                (colors.warning, Icon::Warning, "Import finished with issues")
            } else {
                (colors.success, Icon::Check, "Import complete")
            };

            Frame::NONE
                .fill(banner_color.gamma_multiply(0.12))
                .stroke(Stroke::new(0.75, banner_color))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        icons::inline_icon(ui, banner_icon, 14.0, banner_color);
                        ui.label(RichText::new(banner_title).strong().color(banner_color));
                    });
                    ui.label(
                        RichText::new(format!(
                            "Bookmarks: {} imported ({} skipped) · History: {} imported, {} updated · Passwords: {} imported ({} skipped, {} failed)",
                            summary.bookmarks_imported,
                            summary.bookmarks_skipped,
                            summary.history_imported,
                            summary.history_updated,
                            summary.passwords_imported,
                            summary.passwords_skipped,
                            summary.passwords_failed,
                        ))
                        .small(),
                    );
                    if summary.history_imported + summary.history_updated > 0 {
                        ui.label(
                            RichText::new(
                                "Your Top 5 most-visited sites will appear automatically on the New Tab page.",
                            )
                            .small()
                            .color(colors.text_secondary),
                        );
                    }
                });

            // Honest amber guidance for App-Bound Encryption (v20), locked OS keyring / NSS, or failed decrypts.
            if has_password_issues {
                Frame::NONE
                    .fill(colors.warning.gamma_multiply(0.14))
                    .stroke(Stroke::new(1.0, colors.warning))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            icons::inline_icon(ui, Icon::Warning, 14.0, colors.warning);
                            ui.label(
                                RichText::new("Some passwords could not be imported automatically")
                                    .strong()
                                    .color(colors.warning),
                            );
                        });
                        if summary.passwords_locked_app_bound > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "• {} password(s) use Windows App-Bound Encryption (v20) in Chrome/Edge/Brave, \
                                     which blocks direct reading by other apps. Export them as CSV from \
                                     chrome://password-manager/settings or edge://wallet/passwords, then click below.",
                                    summary.passwords_locked_app_bound
                                ))
                                .small(),
                            );
                        }
                        if summary.passwords_locked_keyring > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "• {} password(s) are protected by {}. Export them as CSV from that browser \
                                     and import via the button below.",
                                    summary.passwords_locked_keyring,
                                    platform_keyring_guidance()
                                ))
                                .small(),
                            );
                        }
                        if summary.passwords_failed > 0 {
                            ui.label(
                                RichText::new(format!(
                                    "• {} password entry(ies) failed to decrypt or read ({}). You can export your \
                                     passwords as CSV from that browser and import them in one click below.",
                                    summary.passwords_failed,
                                    platform_failure_guidance()
                                ))
                                .small(),
                            );
                        }
                        if ui
                            .add_enabled(
                                !file_dialog_busy,
                                Button::new("Import Exported CSV…").corner_radius(CornerRadius::same(6)),
                            )
                            .clicked()
                        {
                            outcome.file_dialog = Some(FileDialogRequest::first_run_import_file());
                        }
                    });
            }

            let mut seen_warnings = HashSet::new();
            for warn_msg in summary
                .warnings
                .iter()
                .map(String::as_str)
                .filter(|w| !w.trim().is_empty() && seen_warnings.insert(*w))
                .take(3)
            {
                ui.label(
                    RichText::new(format!("Note: {warn_msg}"))
                        .small()
                        .color(colors.text_muted),
                );
            }
        }

        if self.safari_fda_blocked {
            Frame::NONE
                .fill(colors.warning.gamma_multiply(0.14))
                .stroke(Stroke::new(0.75, colors.warning))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        icons::inline_icon(ui, Icon::Warning, 13.0, colors.warning);
                        ui.label(
                            RichText::new(
                                "Safari data requires macOS Full Disk Access (System Settings > Privacy & Security > Full Disk Access), \
                                 or you can export Safari Bookmarks HTML / Passwords CSV and click 'Import Chrome CSV / File…'.",
                            )
                            .small()
                            .color(colors.warning),
                        );
                    });
                });
        }

        ui.separator();

        // Footer Navigation Row
        ui.horizontal(|ui| {
            if self.is_initial_setup {
                if ui
                    .add_enabled(
                        !self.importing,
                        Button::new("Skip for now").corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                {
                    *finish_setup = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if accent_next_button(
                        ui,
                        "Next: Appearance & Privacy",
                        !self.importing,
                        colors,
                    )
                    .clicked()
                    {
                        self.step = FirstRunStep::AppearancePrivacy;
                    }
                });
            } else {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let done_btn = Button::new(RichText::new("Done").color(Color32::WHITE))
                        .fill(colors.accent)
                        .corner_radius(CornerRadius::same(8));
                    if ui.add_enabled(!self.importing, done_btn).clicked() {
                        *close_now = true;
                    }
                });
            }
        });
    }

    fn render_appearance_privacy_step(
        &mut self,
        ui: &mut egui::Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
        outcome: &mut FirstRunRenderOutcome,
        finish_setup: &mut bool,
    ) {
        ui.label(
            RichText::new(
                "Pick a theme with live preview and review Astralis's default privacy protections.",
            )
            .small()
            .color(colors.text_secondary),
        );
        ui.separator();

        ui.label(RichText::new("Theme").strong());
        let (active_theme_id, quick_themes): (String, Vec<_>) = {
            let mgr = engine.profile.themes.read();
            let active = mgr.active_id().to_string();
            let preferred = ["astralis-dark", "astralis-light", "nord", "high-contrast"];
            let mut list = Vec::new();
            for id in preferred {
                if let Some(theme) = mgr.list_themes().into_iter().find(|t| t.id == id) {
                    list.push(theme.clone());
                }
            }
            if list.is_empty() {
                list = mgr.list_themes().into_iter().take(4).cloned().collect();
            }
            (active, list)
        };

        let mut picked_theme: Option<String> = None;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
            for theme in &quick_themes {
                let is_active = theme.id == active_theme_id;
                let stroke = if is_active {
                    Stroke::new(1.5, colors.accent)
                } else {
                    Stroke::new(0.75, colors.border)
                };
                Frame::NONE
                    .fill(colors.input_bg)
                    .stroke(stroke)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.set_min_width(120.0);
                        ui.vertical(|ui| {
                            if ui
                                .selectable_label(is_active, RichText::new(&theme.name).strong())
                                .clicked()
                            {
                                picked_theme = Some(theme.id.clone());
                            }
                            ui.horizontal(|ui| {
                                for hex in [
                                    theme.palette.window_bg,
                                    theme.palette.toolbar_bg,
                                    theme.palette.accent,
                                    theme.palette.incognito_accent,
                                ] {
                                    let (rect, _) = ui.allocate_exact_size(
                                        Vec2::splat(14.0),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter().rect_filled(
                                        rect,
                                        CornerRadius::same(3),
                                        hex.to_egui(),
                                    );
                                }
                            });
                        });
                    });
            }
        });
        if let Some(theme_id) = picked_theme
            && engine.profile.set_active_theme(&theme_id).is_ok()
        {
            outcome.invalidate_theme = true;
            outcome.reload_internal_pages = true;
            engine.notify_all_webviews_theme();
        }

        ui.add_space(4.0);
        ui.separator();
        ui.label(RichText::new("Shields & Privacy").strong());

        let mode = engine.profile.https_policy.mode();
        ui.horizontal(|ui| {
            ui.label("HTTPS Protection:");
            if ui
                .selectable_label(mode == HttpsMode::HttpsFirst, "HTTPS-First (Recommended)")
                .clicked()
            {
                engine.profile.https_policy.set_mode(HttpsMode::HttpsFirst);
            }
            if ui
                .selectable_label(mode == HttpsMode::HttpsOnly, "HTTPS-Only (Strict)")
                .clicked()
            {
                engine.profile.https_policy.set_mode(HttpsMode::HttpsOnly);
            }
        });

        let mut blocker_enabled = engine.profile.content_blocker.is_enabled();
        let rule_count = engine.profile.content_blocker.rule_count();
        if ui
            .checkbox(
                &mut blocker_enabled,
                format!("Block trackers & known malware domains ({rule_count} built-in rules)"),
            )
            .changed()
        {
            engine.profile.content_blocker.set_enabled(blocker_enabled);
        }

        Frame::NONE
            .fill(colors.input_bg)
            .stroke(Stroke::new(0.75, colors.border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    icons::inline_icon(ui, Icon::Check, 12.0, colors.success);
                    ui.label(
                        RichText::new("Global Privacy Control (Sec-GPC: 1) enabled by default")
                            .small()
                            .color(colors.success),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    icons::inline_icon(ui, Icon::Check, 12.0, colors.success);
                    ui.label(
                        RichText::new(format!(
                            "All local stores encrypted at rest (XChaCha20-Poly1305) · Keyring: {}",
                            engine.profile.keyring_backend
                        ))
                        .small()
                        .color(colors.text_secondary),
                    );
                });
            });

        ui.separator();
        ui.horizontal(|ui| {
            if icons::icon_text_button(
                ui,
                Icon::Back,
                13.0,
                "Back",
                colors.text_primary,
                colors.text_primary,
                colors.input_bg,
                colors.tab_hover_bg,
                8,
            )
            .clicked()
            {
                self.step = FirstRunStep::Import;
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let start_btn = Button::new(RichText::new("Start Browsing").color(Color32::WHITE))
                    .fill(colors.accent)
                    .corner_radius(CornerRadius::same(8));
                if ui.add(start_btn).clicked() {
                    *finish_setup = true;
                }
            });
        });
    }
}

fn platform_keyring_guidance() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "a locked Linux keyring (GNOME Keyring / Secret Service or KDE KWallet) or a Firefox Primary Password"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS Keychain access restrictions or a Firefox Primary Password"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows DPAPI / App-Bound Encryption (v20) or a Firefox Primary Password"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "the OS keyring or a Firefox Primary Password"
    }
}

fn platform_failure_guidance() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "e.g. locked GNOME Keyring or KDE KWallet, Firefox Primary Password, or an incompatible browser encryption key"
    }
    #[cfg(target_os = "macos")]
    {
        "e.g. denied/locked macOS Keychain access, Firefox Primary Password, or an incompatible browser encryption key"
    }
    #[cfg(target_os = "windows")]
    {
        "e.g. Windows App-Bound Encryption (v20), DPAPI mismatch, Firefox Primary Password, or a locked browser database"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "e.g. OS keyring lock, Firefox Primary Password, or an unreadable database"
    }
}

fn accent_next_button(
    ui: &mut egui::Ui,
    label: &str,
    enabled: bool,
    colors: ChromeColors,
) -> egui::Response {
    let font_id = FontId::proportional(13.0);
    let text_color = if enabled {
        Color32::WHITE
    } else {
        Color32::WHITE.gamma_multiply(0.55)
    };
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_id.clone(), text_color);
    let pad_x = 12.0;
    let gap = 6.0;
    let icon_size = 13.0;
    let width = pad_x + galley.size().x + gap + icon_size + pad_x;
    let height = (galley.size().y + 10.0).max(26.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, height), sense);
    let fill = if !enabled {
        colors.accent.gamma_multiply(0.45)
    } else if response.hovered() || response.is_pointer_button_down_on() {
        colors.accent.lerp_to_gamma(Color32::WHITE, 0.12)
    } else {
        colors.accent
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(8), fill);
    let text_pos = pos2(rect.min.x + pad_x, rect.center().y);
    ui.painter()
        .text(text_pos, Align2::LEFT_CENTER, label, font_id, text_color);
    let icon_center = pos2(
        rect.min.x + pad_x + galley.size().x + gap + icon_size * 0.5,
        rect.center().y,
    );
    icons::paint_icon(ui.painter(), icon_center, icon_size, Icon::Forward, text_color);
    response
}

/// Formats a concise user-facing status string summarizing a password [`ImportReport`].
pub fn format_password_import_status(source_label: &str, rep: &ImportReport) -> String {
    let mut parts = vec![format!("{} imported", rep.imported)];
    if rep.updated > 0 {
        parts.push(format!("{} updated", rep.updated));
    }
    if rep.skipped > 0 {
        parts.push(format!("{} skipped", rep.skipped));
    }
    if rep.locked_app_bound > 0 {
        parts.push(format!("{} v20 app-bound locked", rep.locked_app_bound));
    }
    if rep.locked_keyring > 0 {
        parts.push(format!("{} keyring/NSS locked", rep.locked_keyring));
    }
    if rep.failed > 0 {
        parts.push(format!("{} failed", rep.failed));
    }
    let mut msg = format!(
        "Imported from '{}' ({:?}): {}.",
        source_label,
        rep.format_detected,
        parts.join(", ")
    );
    if let Some(first_warn) = rep.warnings.first() {
        msg.push_str(&format!(" Note: {first_warn}"));
    }
    msg
}
