//! Native browser password autofill engine, page observer/fill scripts, per-tab state,
//! zeroized credential staging, and `egui` UI components for Astralis.
//!
//! # Security Architecture
//! - **Zero secrets in `UserScript`:** [`autofill_observer_user_script`] runs in the page's main JS
//!   world (Servo has no isolated script world), so it NEVER accesses vault secrets and NEVER makes
//!   network or `astralis-rpc://` calls (avoiding `connect-src` CSP traps).
//! - **Explicit user intent:** Credentials are only injected via [`build_autofill_script`] after an
//!   explicit click inside native `egui` chrome.
//! - **Zeroize on drop:** [`PendingSubmittedCreds`], [`PendingSavePrompt`], and [`StagedUsername`]
//!   zeroize credential strings on `Drop` and redact secrets in `Debug`.
//! - **Incognito & downgrade protection:** Save/Update prompts are strictly suppressed in incognito
//!   mode, and insecure non-loopback `http://` pages suppress auto-banners and display an explicit
//!   warning in manual popovers.

use std::fmt;
use std::time::{Duration, Instant};

use astralis_theme::ChromeColors;
use astralis_vault::{PasswordEntry, Vault, normalize_origin, registrable_domain};
use egui::{
    Align, Align2, Area, Button, Color32, Context, CornerRadius, FontId, Frame, Id, Key, Layout,
    Order, Panel, Popup, PopupCloseBehavior, PopupKind, Rect, RectAlign, Response, RichText,
    ScrollArea, Sense, Shadow, Stroke, TextEdit, Ui, Vec2, pos2,
};
use serde::{Deserialize, Serialize};
use servo::{InputMethodType, UserScript};
use url::Url;
use zeroize::Zeroize;

use crate::ui::icons::{self, Icon};

/// Time-to-live for a username staged during Step 1 of a 2-step login flow (5 minutes).
pub const STAGED_USERNAME_TTL: Duration = Duration::from_secs(5 * 60);

/// Delay after `LoadComplete` before firing a follow-up probe for late-hydrated SPA login forms.
pub const SPA_HYDRATION_PROBE_DELAY: Duration = Duration::from_millis(750);

/// Delay after a submit trigger before draining SPA submit state on pages that do not navigate.
pub const POST_SUBMIT_DRAIN_DELAY: Duration = Duration::from_millis(300);

// ---------------------------------------------------------------------------
// Engine Lifecycle Events & Core Data Types
// ---------------------------------------------------------------------------

/// Lightweight autofill lifecycle event emitted by `BrowserEngine` and drained by `BrowserChrome`.
#[derive(Debug, Clone, PartialEq)]
pub enum AutofillEngineEvent {
    UrlChanged {
        tab_id: u64,
        url: String,
    },
    LoadComplete {
        tab_id: u64,
        url: String,
    },
    InputFocused {
        tab_id: u64,
        kind: InputMethodType,
        rect_device_px: [i32; 4],
    },
    InputBlurred {
        tab_id: u64,
    },
    NavigationSubmitting {
        tab_id: u64,
        url: String,
    },
}

/// Returns `true` if `kind` is an HTML input method type that can participate in login autofill.
pub fn is_autofill_relevant_input_method(kind: InputMethodType) -> bool {
    matches!(
        kind,
        InputMethodType::Password
            | InputMethodType::Email
            | InputMethodType::Text
            | InputMethodType::Tel
    )
}

/// Controls which fields [`build_autofill_script`] populates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutofillFillMode {
    /// Fill both username and password on `login` forms, username only on `username-step`,
    /// and password only on `password-step`.
    #[default]
    Auto,
    /// Fill only the detected or focused username/email input.
    UsernameOnly,
    /// Fill only the detected or focused password input.
    PasswordOnly,
    /// Fill both username and password if visible inputs can be located.
    Both,
}

impl AutofillFillMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::UsernameOnly => "username-only",
            Self::PasswordOnly => "password-only",
            Self::Both => "both",
        }
    }
}

/// Login form classification detected by the page observer and probe script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AutofillFormMode {
    #[default]
    #[serde(rename = "none", alias = "None")]
    None,
    #[serde(rename = "login", alias = "Login")]
    Login,
    #[serde(rename = "password-step", alias = "PasswordStep")]
    PasswordStep,
    #[serde(rename = "username-step", alias = "UsernameStep")]
    UsernameStep,
}

impl AutofillFormMode {
    /// Returns `true` when any login or 2-step authentication input was detected.
    pub const fn is_detected(self) -> bool {
        !matches!(self, Self::None)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Login => "login",
            Self::PasswordStep => "password-step",
            Self::UsernameStep => "username-step",
        }
    }
}

/// Role of the currently focused input reported by the page probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FocusedInputKind {
    #[default]
    #[serde(rename = "none", alias = "None")]
    None,
    #[serde(rename = "username", alias = "Username")]
    Username,
    #[serde(rename = "password", alias = "Password")]
    Password,
}

/// CSS-pixel bounding rectangle of the currently focused login input relative to the top viewport.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FocusedInputRectCss {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Credentials captured on form submit / submit-button click / Enter keydown and drained by probe.
///
/// Automatically zeroizes `username` and `password` on `Drop` and redacts both in `Debug`.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingSubmittedCreds {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub step: String,
}

impl Drop for PendingSubmittedCreds {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

impl fmt::Debug for PendingSubmittedCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSubmittedCreds")
            .field(
                "username",
                &if self.username.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("origin", &self.origin)
            .field("step", &self.step)
            .finish()
    }
}

/// JSON payload returned by evaluating [`build_autofill_probe_script`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofillProbeResult {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub has_username: bool,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub form_mode: AutofillFormMode,
    #[serde(default)]
    pub focused_kind: FocusedInputKind,
    #[serde(default)]
    pub focused_rect_css: Option<FocusedInputRectCss>,
    #[serde(default)]
    pub pending_submit: Option<PendingSubmittedCreds>,
}

/// JSON payload returned by evaluating [`build_autofill_script`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AutofillFillOutcome {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub filled_username: bool,
    #[serde(default)]
    pub filled_password: bool,
    #[serde(default)]
    pub form_mode: AutofillFormMode,
}

/// Parses the JSON string returned from evaluating [`build_autofill_probe_script`].
pub fn parse_probe_result_json(raw: &str) -> Option<AutofillProbeResult> {
    serde_json::from_str::<AutofillProbeResult>(raw.trim()).ok()
}

/// Parses the JSON string returned from evaluating [`build_autofill_script`].
pub fn parse_fill_outcome_json(raw: &str) -> Option<AutofillFillOutcome> {
    serde_json::from_str::<AutofillFillOutcome>(raw.trim()).ok()
}

/// Formats truthful user-facing status feedback `(message, is_warning)` for an [`AutofillFillOutcome`].
pub fn format_fill_outcome_message(outcome: &AutofillFillOutcome, username: &str) -> (String, bool) {
    let label = if username.trim().is_empty() {
        "saved login"
    } else {
        username.trim()
    };
    match (outcome.filled_username, outcome.filled_password) {
        (true, true) => (format!("Filled username & password for '{label}'."), false),
        (true, false) => (format!("Filled username for '{label}'."), false),
        (false, true) => (format!("Filled password for '{label}'."), false),
        (false, false) => (
            "No visible login form found on this page.".to_string(),
            true,
        ),
    }
}

// ---------------------------------------------------------------------------
// Save / Update Classification & Per-Tab State
// ---------------------------------------------------------------------------

/// Distinguishes creating a new vault entry vs. updating an existing entry's password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavePromptMode {
    Save,
    Update { existing_id: String },
}

/// Pending Save / Update Password prompt awaiting user confirmation in the native top bar.
///
/// Zeroizes `username` and `password` on `Drop` and redacts both in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingSavePrompt {
    pub origin: String,
    pub url: String,
    pub host_display: String,
    pub username: String,
    pub password: String,
    pub mode: SavePromptMode,
    pub show_password: bool,
}

impl Drop for PendingSavePrompt {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

impl fmt::Debug for PendingSavePrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSavePrompt")
            .field("origin", &self.origin)
            .field("host_display", &self.host_display)
            .field(
                "username",
                &if self.username.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("password", &"[REDACTED]")
            .field("mode", &self.mode)
            .finish()
    }
}

/// Username (and optional chosen entry ID) staged during Step 1 of a 2-step login flow.
///
/// Zeroizes `username` on `Drop`, redacts it in `Debug`, and expires after [`STAGED_USERNAME_TTL`].
#[derive(Clone, PartialEq, Eq)]
pub struct StagedUsername {
    pub registrable_domain: String,
    pub origin: String,
    pub username: String,
    pub selected_entry_id: Option<String>,
    pub staged_at: Instant,
}

impl StagedUsername {
    /// Creates a new staged username scoped to `url`'s normalized origin and registrable domain.
    pub fn new(
        url: &Url,
        username: String,
        selected_entry_id: Option<String>,
        now: Instant,
    ) -> Self {
        let origin = normalize_origin(url);
        let reg = url
            .host_str()
            .and_then(registrable_domain)
            .unwrap_or_default();
        Self {
            registrable_domain: reg,
            origin,
            username,
            selected_entry_id,
            staged_at: now,
        }
    }

    /// Returns `true` if this staged username has exceeded [`STAGED_USERNAME_TTL`].
    pub fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.staged_at) > STAGED_USERNAME_TTL
    }

    /// Returns `true` if this staged username is still fresh and matches `url` (exact origin or eTLD+1).
    pub fn matches_url(&self, url: &Url, now: Instant) -> bool {
        if self.is_expired(now) {
            return false;
        }
        let target_origin = normalize_origin(url);
        if !target_origin.is_empty() && target_origin == self.origin {
            return true;
        }
        if !self.registrable_domain.is_empty()
            && let Some(host) = url.host_str()
            && let Some(reg) = registrable_domain(host)
        {
            return reg == self.registrable_domain;
        }
        false
    }
}

impl Drop for StagedUsername {
    fn drop(&mut self) {
        self.username.zeroize();
    }
}

impl fmt::Debug for StagedUsername {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagedUsername")
            .field("registrable_domain", &self.registrable_domain)
            .field("origin", &self.origin)
            .field("username", &"[REDACTED]")
            .field("selected_entry_id", &self.selected_entry_id)
            .field("staged_at", &self.staged_at)
            .finish()
    }
}

/// Returns `true` when `url` is an unencrypted `http://` page on a non-loopback host.
pub fn is_insecure_non_loopback_http(url: &Url) -> bool {
    if !url.scheme().eq_ignore_ascii_case("http") {
        return false;
    }
    let Some(host) = url.host_str() else {
        return true;
    };
    let h = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    !(h == "localhost" || h.ends_with(".localhost") || h == "127.0.0.1" || h == "::1")
}

/// Returns `true` if `entry`'s stored origin matches `page_url`'s normalized origin exactly.
pub fn is_exact_origin_match(entry: &PasswordEntry, page_url: &Url) -> bool {
    let target = normalize_origin(page_url);
    if target.is_empty() {
        return false;
    }
    if let Ok(u) = Url::parse(entry.origin.trim())
        && normalize_origin(&u) == target
    {
        return true;
    }
    if let Ok(u) = Url::parse(entry.url.trim())
        && normalize_origin(&u) == target
    {
        return true;
    }
    entry.origin.trim().eq_ignore_ascii_case(&target)
}

/// Classifies submitted credentials into a Save or Update prompt, or returns `None` when the
/// prompt must be suppressed (incognito, non-web URL, empty password, origin blocked in
/// `never_save_origins`, or identical credential already stored in `vault`).
pub fn classify_submitted_credentials(
    vault: &Vault,
    page_url: &Url,
    creds: &PendingSubmittedCreds,
    staged_username: Option<&StagedUsername>,
    is_incognito: bool,
    is_save_blocked: bool,
    now: Instant,
) -> Option<PendingSavePrompt> {
    if is_incognito || is_save_blocked {
        return None;
    }
    if !matches!(page_url.scheme(), "http" | "https") {
        return None;
    }
    if creds.password.is_empty() {
        return None;
    }
    let origin = normalize_origin(page_url);
    if origin.is_empty() {
        return None;
    }

    let resolved_username = if !creds.username.trim().is_empty() {
        creds.username.trim().to_string()
    } else if let Some(staged) = staged_username.filter(|s| s.matches_url(page_url, now)) {
        staged.username.trim().to_string()
    } else {
        String::new()
    };

    let mode = if let Some(existing) = vault.find_by_origin_and_username(page_url, &resolved_username)
    {
        if existing.password == creds.password {
            // Identical credential already stored — no prompt needed.
            return None;
        }
        SavePromptMode::Update {
            existing_id: existing.id.clone(),
        }
    } else {
        // On a password-only Step 2 where no username was captured/staged, avoid nagging if an
        // exact-origin entry already stores this exact password.
        if resolved_username.is_empty()
            && vault
                .find_passwords_for_url(page_url)
                .into_iter()
                .any(|e| is_exact_origin_match(e, page_url) && e.password == creds.password)
        {
            return None;
        }
        SavePromptMode::Save
    };

    let host_display = page_url
        .host_str()
        .map(|h| match page_url.port() {
            Some(port) => format!("{h}:{port}"),
            None => h.to_string(),
        })
        .unwrap_or_else(|| origin.clone());

    Some(PendingSavePrompt {
        origin,
        url: page_url.as_str().to_string(),
        host_display,
        username: resolved_username,
        password: creds.password.clone(),
        mode,
        show_password: false,
    })
}

/// Per-tab autofill detection, focus, 2-step staging, and Save/Update prompt state.
#[derive(Debug, Default)]
pub struct TabAutofillState {
    /// URL string reported by the last completed probe.
    pub last_probed_url: Option<String>,
    /// Form layout classification from the latest probe.
    pub form_mode: AutofillFormMode,
    /// Whether a visible username/email input was detected.
    pub has_username: bool,
    /// Whether a visible password input was detected.
    pub has_password: bool,
    /// Focused login input role reported by the latest probe.
    pub focused_kind: FocusedInputKind,
    /// Focused login input CSS bounding box reported by the latest probe.
    pub focused_rect_css: Option<FocusedInputRectCss>,
    /// Active Servo `InputMethod` type when a text/email/password field has focus.
    pub active_ime_kind: Option<InputMethodType>,
    /// Active Servo `InputMethod` device-pixel bounding box `[min_x, min_y, max_x, max_y]`.
    pub active_ime_rect_device_px: Option<[i32; 4]>,
    /// Normalized origin for which the user dismissed the compact top autofill bar in this tab.
    pub bar_dismissed_origin: Option<String>,
    /// Whether the user explicitly dismissed the focused-input popup for the current focus session.
    pub popup_dismissed_for_focus: bool,
    /// Scheduled deadline for a follow-up SPA hydration probe after `LoadComplete`.
    pub delayed_probe_at: Option<Instant>,
    /// Scheduled deadline for a post-submit SPA drain probe.
    pub post_submit_probe_at: Option<Instant>,
    /// Username staged during Step 1 of a 2-step login (expires after 5 minutes, zeroized on drop).
    pub staged_username: Option<StagedUsername>,
    /// Active Save / Update Password prompt awaiting user action (zeroized on drop).
    pub pending_save: Option<PendingSavePrompt>,
    /// Vault entry ID filled in Step 1 so Step 2 prioritizes the same account.
    pub last_filled_entry_id: Option<String>,
}

impl TabAutofillState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Resets transient per-page form/focus state when the tab navigates to `new_url`.
    ///
    /// Preserves non-expired [`Self::staged_username`] across same-eTLD+1 2-step redirects and
    /// preserves [`Self::pending_save`] across post-login redirects so the user can still confirm.
    pub fn on_navigation(&mut self, new_url: &str, now: Instant) {
        self.form_mode = AutofillFormMode::None;
        self.has_username = false;
        self.has_password = false;
        self.focused_kind = FocusedInputKind::None;
        self.focused_rect_css = None;
        self.active_ime_kind = None;
        self.active_ime_rect_device_px = None;
        self.popup_dismissed_for_focus = false;

        if let Ok(parsed) = Url::parse(new_url) {
            let new_origin = normalize_origin(&parsed);
            if self.bar_dismissed_origin.as_deref() != Some(new_origin.as_str()) {
                self.bar_dismissed_origin = None;
            }
            if let Some(ref staged) = self.staged_username
                && !staged.matches_url(&parsed, now)
            {
                self.staged_username = None;
                self.last_filled_entry_id = None;
            }
        } else {
            self.bar_dismissed_origin = None;
        }
    }

    /// Updates form detection and focus fields from a completed probe result.
    pub fn apply_probe(&mut self, probe: &AutofillProbeResult) {
        self.last_probed_url = if probe.url.is_empty() {
            None
        } else {
            Some(probe.url.clone())
        };
        self.form_mode = probe.form_mode;
        self.has_username = probe.has_username;
        self.has_password = probe.has_password;
        self.focused_kind = probe.focused_kind;
        self.focused_rect_css = probe.focused_rect_css;
    }

    /// Records Servo `InputMethod` focus geometry and resets per-focus popup dismissal.
    pub fn on_input_focused(&mut self, kind: InputMethodType, rect_device_px: [i32; 4]) {
        self.active_ime_kind = Some(kind);
        self.active_ime_rect_device_px = Some(rect_device_px);
        self.popup_dismissed_for_focus = false;
        if kind == InputMethodType::Password {
            self.focused_kind = FocusedInputKind::Password;
        }
    }

    /// Clears Servo `InputMethod` focus state when an input loses focus.
    pub fn on_input_blurred(&mut self) {
        self.active_ime_kind = None;
        self.active_ime_rect_device_px = None;
        self.focused_kind = FocusedInputKind::None;
        self.focused_rect_css = None;
        self.popup_dismissed_for_focus = false;
    }

    /// Stages a Step-1 username (no-op in incognito or for empty usernames).
    pub fn stage_username(
        &mut self,
        url: &Url,
        username: String,
        selected_entry_id: Option<String>,
        is_incognito: bool,
        now: Instant,
    ) {
        if is_incognito || username.trim().is_empty() {
            return;
        }
        if let Some(ref id) = selected_entry_id {
            self.last_filled_entry_id = Some(id.clone());
        }
        self.staged_username = Some(StagedUsername::new(
            url,
            username.trim().to_string(),
            selected_entry_id,
            now,
        ));
    }

    /// Returns the active non-expired staged username for `url`, evicting it if expired.
    pub fn active_staged_username(&mut self, url: &Url, now: Instant) -> Option<&StagedUsername> {
        let keep = self
            .staged_username
            .as_ref()
            .is_some_and(|s| s.matches_url(url, now));
        if !keep {
            self.staged_username = None;
            return None;
        }
        self.staged_username.as_ref()
    }

    /// Dismisses the compact top autofill bar for the current page's normalized origin.
    pub fn dismiss_bar_for_url(&mut self, url: Option<&Url>) {
        self.bar_dismissed_origin = url.map(normalize_origin).filter(|s| !s.is_empty());
    }

    /// Dismisses and immediately zeroizes any pending Save / Update Password prompt.
    pub fn dismiss_save_prompt(&mut self) {
        self.pending_save = None;
    }

    /// Immediately drops and zeroizes all sensitive credential state held for this tab.
    pub fn clear_sensitive(&mut self) {
        self.staged_username = None;
        self.pending_save = None;
        self.last_filled_entry_id = None;
    }

    /// Returns `true` when the compact top autofill bar should be shown automatically.
    pub fn should_show_autofill_bar(
        &self,
        current_url: Option<&Url>,
        match_count: usize,
        is_insecure_http: bool,
    ) -> bool {
        if match_count == 0 || !self.form_mode.is_detected() || is_insecure_http {
            return false;
        }
        if let Some(url) = current_url {
            let origin = normalize_origin(url);
            if !origin.is_empty() && self.bar_dismissed_origin.as_deref() == Some(origin.as_str()) {
                return false;
            }
        }
        true
    }

    /// Returns `true` when the focused-input floating suggestion popup should be rendered.
    pub fn should_show_focused_popup(&self, match_count: usize) -> bool {
        if match_count == 0 || self.popup_dismissed_for_focus {
            return false;
        }
        let has_anchor =
            self.active_ime_rect_device_px.is_some() || self.focused_rect_css.is_some();
        if !has_anchor {
            return false;
        }
        self.focused_kind != FocusedInputKind::None
            || self.active_ime_kind == Some(InputMethodType::Password)
    }
}

// ---------------------------------------------------------------------------
// Non-Secret UI Candidate Metadata & UI Actions
// ---------------------------------------------------------------------------

/// Non-secret display representation of a matching vault password entry for `egui` widgets.
///
/// Omits the plaintext password so UI state never duplicates secrets; on user click, the caller
/// looks up `entry_id` in the vault and executes [`build_autofill_script`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutofillCandidate {
    pub entry_id: String,
    pub title: String,
    pub username: String,
    pub origin: String,
    pub is_exact_origin: bool,
}

impl AutofillCandidate {
    pub fn from_entry(entry: &PasswordEntry, page_url: Option<&Url>) -> Self {
        let is_exact_origin = page_url.is_some_and(|u| is_exact_origin_match(entry, u));
        Self {
            entry_id: entry.id.clone(),
            title: entry.title.clone(),
            username: entry.username.clone(),
            origin: entry.origin.clone(),
            is_exact_origin,
        }
    }

    /// Human-readable primary label (`username` when non-empty, otherwise `title` or `"Saved login"`).
    pub fn display_username(&self) -> &str {
        let u = self.username.trim();
        if !u.is_empty() {
            u
        } else if !self.title.trim().is_empty() {
            self.title.trim()
        } else {
            "(no username)"
        }
    }

    /// Compact host label extracted from `origin` for displaying subdomain badges.
    pub fn origin_host_label(&self) -> String {
        Url::parse(self.origin.trim())
            .ok()
            .and_then(|u| {
                u.host_str().map(|h| match u.port() {
                    Some(port) => format!("{h}:{port}"),
                    None => h.to_string(),
                })
            })
            .unwrap_or_else(|| self.origin.clone())
    }
}

/// Builds a prioritized list of [`AutofillCandidate`]s for `page_url`, promoting
/// `prioritized_entry_id` (e.g. chosen during Step 1 of a 2-step login) to the front.
pub fn candidates_for_url(
    vault: &Vault,
    page_url: &Url,
    prioritized_entry_id: Option<&str>,
) -> Vec<AutofillCandidate> {
    let mut out: Vec<AutofillCandidate> = vault
        .find_passwords_for_url(page_url)
        .into_iter()
        .map(|entry| AutofillCandidate::from_entry(entry, Some(page_url)))
        .collect();

    if let Some(prio_id) = prioritized_entry_id
        && let Some(pos) = out.iter().position(|c| c.entry_id == prio_id)
        && pos > 0
    {
        let chosen = out.remove(pos);
        out.insert(0, chosen);
    }
    out
}

/// Typed action returned by all native `egui` autofill widgets for `BrowserChrome` to handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutofillUiAction {
    None,
    /// User clicked an account to autofill into the active tab.
    FillEntry {
        entry_id: String,
        mode: AutofillFillMode,
    },
    /// User clicked "Manage passwords…" to open the Passwords side drawer.
    OpenPasswordsDrawer,
    /// User dismissed the compact top autofill bar for this tab and origin.
    DismissAutofillBar,
    /// User dismissed the focused-input floating suggestion popup.
    DismissFocusedPopup,
    /// User clicked Save / Update in the Save Password bar.
    ConfirmSavePassword,
    /// User clicked "Never for this site" in the Save Password bar.
    NeverSaveForOrigin(String),
    /// User clicked "Not now" / Close in the Save Password bar.
    DismissSavePrompt,
}

// ---------------------------------------------------------------------------
// JavaScript Escaping, Observer UserScript, Probe Script, and Fill Script
// ---------------------------------------------------------------------------

/// Safely encodes a Rust string as a JavaScript string literal, additionally escaping HTML/script
/// delimiters (`<`, `>`, `&`) and Unicode line terminators (`U+2028`, `U+2029`).
pub fn safe_js_string(s: &str) -> String {
    let json = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string());
    json.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Returns the zero-secret, main-world-safe autofill page observer wrapped as a Servo [`UserScript`].
///
/// Features:
/// - Top-frame only (`window.top === window.self`).
/// - Recursive open Shadow DOM and same-origin `<iframe>` input collection (bounded depth & node count)
///   with cheap attribute pre-filtering so non-login pages never trigger `getComputedStyle` /
///   `getBoundingClientRect` reflows on plain text inputs.
/// - Visibility, interactability, honeypot, OTP/CAPTCHA, and search-bar rejection.
/// - Form-scoped & container-scoped classification (`login`, `password-step`, `username-step`, `none`).
/// - Zero `MutationObserver` overhead (probing is driven by engine lifecycle events in `chrome.rs`)
///   and lazy listener attachment for same-origin iframes only when login inputs are detected.
/// - O(1) fast-bail capture-phase `focusin` (`composedPath()[0]`), `submit`, submit-button `click`,
///   and `Enter` tracking with zero-reflow credential capture exposed via
///   `globalThis.__astralisAutofill.probe(drainSubmit)`.
pub fn autofill_observer_user_script() -> UserScript {
    UserScript::new(AUTOFILL_OBSERVER_JS.to_string(), None)
}

/// Builds a CSP-immune JS probe snippet evaluated via `WebView::evaluate_javascript`.
///
/// Pass `drain_submit = false` on incognito/private tabs so submitted credentials are never drained.
/// Returns a JSON string deserializable into [`AutofillProbeResult`].
pub fn build_autofill_probe_script(drain_submit: bool) -> String {
    let drain_lit = if drain_submit { "true" } else { "false" };
    let mut script = String::with_capacity(AUTOFILL_PROBE_FALLBACK_JS.len() + 192);
    script.push_str("(function(){\nconst __drain = ");
    script.push_str(drain_lit);
    script.push_str(";\n");
    script.push_str(AUTOFILL_PROBE_FALLBACK_JS);
    script.push_str("\n})();");
    script
}

/// Builds a framework-compatible, React 16–19 / Shadow DOM / same-origin iframe / 2-step safe
/// JavaScript autofill snippet returning JSON deserializable into [`AutofillFillOutcome`].
pub fn build_autofill_script(username: &str, password: &str, mode: AutofillFillMode) -> String {
    let user_js = safe_js_string(username);
    let pass_js = safe_js_string(password);
    let mut script =
        String::with_capacity(AUTOFILL_FILL_BODY_JS.len() + user_js.len() + pass_js.len() + 128);
    script.push_str("(function(){\nconst __u = ");
    script.push_str(&user_js);
    script.push_str(";\nconst __p = ");
    script.push_str(&pass_js);
    script.push_str(";\nconst __mode = \"");
    script.push_str(mode.as_str());
    script.push_str("\";\n");
    script.push_str(AUTOFILL_FILL_BODY_JS);
    script.push_str("\n})();");
    script
}

const AUTOFILL_OBSERVER_JS: &str = r##"(function() {
  try {
    if (window.top !== window.self) return;
    if (globalThis.__astralisAutofill && globalThis.__astralisAutofill.v === 1) return;

    const MAX_DEPTH = 10;
    const MAX_SHADOW_SCAN = 2500;
    const MAX_INPUTS = 128;

    const RE_NON_LOGIN = /\b(search|query|filter|keyword|find|lookup|captcha|recaptcha|hcaptcha|otp|totp|one[-_]?time|2fa|mfa|verification[-_ ]?code|security[-_ ]?code|promo|coupon|voucher|zip|postal|cvv|cvc|card[-_ ]?number)\b/i;
    const RE_USER_SIGNAL = /(email|e-mail|user(name)?|userid|log[-_ ]?in|sign[-_ ]?in|account|identifier|handle|member)/i;
    const LOGIN_FORM_SELECTOR = 'input[type="password"], input[type="email"], input[autocomplete*="username" i], input[autocomplete*="password" i]';

    let pendingSubmit = null;
    let lastFocusedInput = null;
    let lastFocusedUserEl = null;
    let lastFocusedPassEl = null;
    let lastFocusedPlainUserEl = null;
    let lastFocusedIsLogin = false;
    let hasLoginCandidate = false;
    let cachedUserEl = null;
    let cachedPassEl = null;
    let cachedFormMode = "none";
    let cachedSummary = null;
    const hookedDocs = new WeakSet();

    function getWin(el) {
      return (el && el.ownerDocument && el.ownerDocument.defaultView) || window;
    }

    function getFieldMeta(el) {
      const attrs = [
        el.getAttribute && el.getAttribute("name"),
        el.id,
        el.getAttribute && el.getAttribute("placeholder"),
        el.getAttribute && el.getAttribute("aria-label"),
        el.getAttribute && el.getAttribute("autocomplete"),
        el.getAttribute && el.getAttribute("data-testid")
      ];
      return attrs.filter(Boolean).join(" ");
    }

    function isCheaplyInteractableAttr(el) {
      if (!el || el.tagName !== "INPUT") return false;
      if (el.isConnected === false || el.disabled || el.readOnly || el.hidden) return false;
      const t = (el.type || "text").toLowerCase();
      if (t !== "password" && t !== "email" && t !== "text" && t !== "tel") return false;
      if (el.getAttribute && el.getAttribute("aria-hidden") === "true") return false;
      if (el.closest && el.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
      return true;
    }

    function isVisuallyVisible(el) {
      const win = getWin(el);
      let style = null;
      try { style = win.getComputedStyle(el); } catch (_) {}
      if (style) {
        if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") {
          return false;
        }
        const op = parseFloat(style.opacity);
        if (!Number.isNaN(op) && op <= 0.0) return false;
      }

      let rect = null;
      try { rect = el.getBoundingClientRect(); } catch (_) {}
      if (!rect || rect.width < 2 || rect.height < 2) return false;
      if (el.tabIndex < 0 && (rect.right < 0 || rect.bottom < 0 || (style && parseFloat(style.opacity) < 0.05))) {
        return false;
      }
      return true;
    }

    function isPasswordInput(el) {
      if (!el || (el.type || "").toLowerCase() !== "password") return false;
      const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
      if (ac.indexOf("one-time-code") !== -1) return false;
      if (ac.indexOf("password") !== -1) return true;
      const meta = getFieldMeta(el);
      if (RE_NON_LOGIN.test(meta)) return false;
      return true;
    }

    function isSearchOrNonLoginInput(el) {
      const t = (el.type || "text").toLowerCase();
      if (t === "search") return true;
      const role = ((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
      if (role === "searchbox") return true;
      const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
      if (ac.indexOf("one-time-code") !== -1 || /\bcc-/.test(ac)) return true;
      if (/\b(username|email|current-password|new-password)\b/.test(ac)) return false;
      return RE_NON_LOGIN.test(getFieldMeta(el));
    }

    function hasStrongUsernameSignal(el) {
      const t = (el.type || "text").toLowerCase();
      if (t !== "email" && t !== "text" && t !== "tel") return false;
      if (isSearchOrNonLoginInput(el)) return false;
      if (t === "email") return true;
      const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
      if (/\b(username|email)\b/.test(ac)) return true;
      return RE_USER_SIGNAL.test(getFieldMeta(el));
    }

    function isPlausibleUsernameInput(el) {
      const t = (el.type || "text").toLowerCase();
      if (t !== "email" && t !== "text" && t !== "tel") return false;
      return !isSearchOrNonLoginInput(el);
    }

    function collectInputs(rootDoc, attachLoginIframes) {
      const rawPass = [];
      const rawStrongUser = [];
      const rawPlainText = [];
      let scanned = 0;
      let order = 0;

      function walkRoot(root, depth) {
        if (!root || depth > MAX_DEPTH) return;
        try {
          const inputs = root.querySelectorAll("input");
          for (let i = 0; i < inputs.length; i++) {
            const inp = inputs[i];
            if (!isCheaplyInteractableAttr(inp)) continue;
            const t = (inp.type || "text").toLowerCase();
            if (t === "password") {
              if (rawPass.length < MAX_INPUTS && isPasswordInput(inp)) {
                rawPass.push({ el: inp, order: order++ });
              }
            } else if (!isSearchOrNonLoginInput(inp)) {
              if (hasStrongUsernameSignal(inp)) {
                if (rawStrongUser.length < MAX_INPUTS) {
                  rawStrongUser.push({ el: inp, order: order++ });
                }
              } else if (rawPlainText.length < MAX_INPUTS) {
                rawPlainText.push({ el: inp, order: order++ });
              }
            }
          }
        } catch (_) {}

        try {
          const frames = root.querySelectorAll("iframe");
          for (let i = 0; i < frames.length; i++) {
            try {
              const subDoc = frames[i].contentDocument;
              if (subDoc) {
                walkRoot(subDoc, depth + 1);
              }
            } catch (_) {}
          }
        } catch (_) {}

        try {
          const all = root.querySelectorAll("*");
          const limit = Math.min(all.length, MAX_SHADOW_SCAN - scanned);
          for (let i = 0; i < limit; i++) {
            scanned++;
            const node = all[i];
            if (node && node.shadowRoot) {
              walkRoot(node.shadowRoot, depth + 1);
            }
          }
        } catch (_) {}
      }

      walkRoot(rootDoc, 0);

      // Cheap attribute pre-filter: if no password or strong-username input exists anywhere,
      // skip all getComputedStyle / getBoundingClientRect calls on plain text inputs.
      if (rawPass.length === 0 && rawStrongUser.length === 0) {
        return { inputs: [], visibleSet: new Set() };
      }

      const visibleEntries = [];
      const visiblePass = [];
      const visibleSet = new Set();

      for (let i = 0; i < rawPass.length; i++) {
        const item = rawPass[i];
        if (isVisuallyVisible(item.el)) {
          visiblePass.push(item.el);
          visibleEntries.push(item);
          visibleSet.add(item.el);
          if (attachLoginIframes && item.el.ownerDocument && item.el.ownerDocument !== document) {
            attachDocumentListeners(item.el.ownerDocument);
          }
        }
      }

      for (let i = 0; i < rawStrongUser.length; i++) {
        const item = rawStrongUser[i];
        if (isVisuallyVisible(item.el)) {
          visibleEntries.push(item);
          visibleSet.add(item.el);
          if (attachLoginIframes && item.el.ownerDocument && item.el.ownerDocument !== document) {
            attachDocumentListeners(item.el.ownerDocument);
          }
        }
      }

      // Plain text/tel inputs are only checked for visibility when a visible password input
      // exists in the same form/container.
      if (visiblePass.length > 0 && rawPlainText.length > 0) {
        for (let i = 0; i < rawPlainText.length; i++) {
          const item = rawPlainText[i];
          let pairedWithPass = false;
          for (let j = 0; j < visiblePass.length; j++) {
            if (sameContainer(item.el, visiblePass[j])) {
              pairedWithPass = true;
              break;
            }
          }
          if (pairedWithPass && isVisuallyVisible(item.el)) {
            visibleEntries.push(item);
            visibleSet.add(item.el);
          }
        }
      }

      visibleEntries.sort(function(a, b) { return a.order - b.order; });
      const out = [];
      const maxOut = Math.min(visibleEntries.length, MAX_INPUTS);
      for (let i = 0; i < maxOut; i++) {
        out.push(visibleEntries[i].el);
      }
      return { inputs: out, visibleSet: visibleSet };
    }

    function deepActiveElement() {
      let cur = document.activeElement;
      let depth = 0;
      while (cur && depth < MAX_DEPTH) {
        depth++;
        if (cur.shadowRoot && cur.shadowRoot.activeElement) {
          cur = cur.shadowRoot.activeElement;
          continue;
        }
        if (cur.tagName === "IFRAME") {
          try {
            if (cur.contentDocument && cur.contentDocument.activeElement) {
              cur = cur.contentDocument.activeElement;
              continue;
            }
          } catch (_) {}
        }
        break;
      }
      return cur || null;
    }

    function isInForm(el, form) {
      if (!el || !form) return false;
      if (el.form) return el.form === form;
      let cur = el.parentNode || el.host;
      let hops = 0;
      while (cur && hops < 10) {
        if (cur === form) return true;
        cur = cur.parentNode || cur.host;
        hops++;
      }
      return false;
    }

    function sameContainer(a, b) {
      if (!a || !b || a.ownerDocument !== b.ownerDocument) return false;
      if (a.form && b.form) return a.form === b.form;
      if (a.form || b.form) {
        const form = a.form || b.form;
        let cur = a.form ? b : a;
        let hops = 0;
        while (cur && hops < 10) {
          if (cur === form) return true;
          cur = cur.parentNode || cur.host;
          hops++;
        }
        return false;
      }
      const aAnc = new Set();
      let curA = a.parentNode || a.host;
      let stepsA = 0;
      while (curA && stepsA < 8) {
        if (curA === a.ownerDocument.body || curA === a.ownerDocument.documentElement) break;
        aAnc.add(curA);
        curA = curA.parentNode || curA.host;
        stepsA++;
      }
      let curB = b.parentNode || b.host;
      let stepsB = 0;
      while (curB && stepsB < 8) {
        if (curB === b.ownerDocument.body || curB === b.ownerDocument.documentElement) break;
        if (aAnc.has(curB)) return true;
        curB = curB.parentNode || curB.host;
        stepsB++;
      }
      return false;
    }

    function findPairedUsername(passEl, otherInputs, allInputs, active) {
      const candidates = [];
      for (let i = 0; i < otherInputs.length; i++) {
        const el = otherInputs[i];
        if (!isPlausibleUsernameInput(el)) continue;
        if (passEl.form && el.form) {
          if (el.form === passEl.form) candidates.push(el);
        } else if (sameContainer(el, passEl)) {
          candidates.push(el);
        }
      }
      if (candidates.length === 0) return null;
      if (active && candidates.indexOf(active) !== -1) return active;

      const passIdx = allInputs.indexOf(passEl);
      let strongBefore = null;
      let anyBefore = null;
      let strongAny = null;
      for (let i = 0; i < candidates.length; i++) {
        const el = candidates[i];
        const strong = hasStrongUsernameSignal(el);
        let precedes = false;
        try {
          const pos = el.compareDocumentPosition(passEl);
          precedes = (pos & 1) ? (allInputs.indexOf(el) < passIdx) : Boolean(pos & 4);
        } catch (_) {
          precedes = allInputs.indexOf(el) < passIdx;
        }
        if (strong && precedes) strongBefore = el;
        if (precedes) anyBefore = el;
        if (strong && !strongAny) strongAny = el;
      }
      return strongBefore || anyBefore || strongAny || candidates[0];
    }

    function viewportRectCss(el) {
      if (!el) return null;
      try {
        const r = el.getBoundingClientRect();
        let ox = 0;
        let oy = 0;
        let doc = el.ownerDocument;
        let hops = 0;
        while (doc && doc !== document && hops < MAX_DEPTH) {
          hops++;
          const frame = doc.defaultView && doc.defaultView.frameElement;
          if (!frame) break;
          const fr = frame.getBoundingClientRect();
          ox += fr.left;
          oy += fr.top;
          doc = frame.ownerDocument;
        }
        return {
          x: Math.round((r.left + ox) * 100) / 100,
          y: Math.round((r.top + oy) * 100) / 100,
          width: Math.round(r.width * 100) / 100,
          height: Math.round(r.height * 100) / 100
        };
      } catch (_) {
        return null;
      }
    }

    function classifyForm() {
      const collected = collectInputs(document, true);
      const inputs = collected.inputs;
      const visibleSet = collected.visibleSet;
      const active = deepActiveElement();
      const passInputs = [];
      const otherInputs = [];

      for (let i = 0; i < inputs.length; i++) {
        const el = inputs[i];
        if (isPasswordInput(el)) {
          passInputs.push(el);
        } else {
          otherInputs.push(el);
        }
      }

      let passEl = null;
      let userEl = null;
      let formMode = "none";

      if (passInputs.length > 0) {
        if (active && passInputs.indexOf(active) !== -1) {
          passEl = active;
        } else if (active && active.form) {
          passEl = passInputs.find(function(p) { return p.form === active.form; }) || passInputs[0];
        } else {
          passEl = passInputs.find(function(p) {
            const ac = ((p.getAttribute && p.getAttribute("autocomplete")) || "").toLowerCase();
            return ac.indexOf("current-password") !== -1;
          }) || passInputs[0];
        }
        userEl = findPairedUsername(passEl, otherInputs, inputs, active);
        formMode = userEl ? "login" : "password-step";
      } else {
        const strongUsers = otherInputs.filter(hasStrongUsernameSignal);
        if (strongUsers.length > 0) {
          userEl = (active && strongUsers.indexOf(active) !== -1) ? active : strongUsers[0];
          formMode = "username-step";
        }
      }

      let focusedKind = "none";
      let focusedRectCss = null;
      const focusCandidate = (active && active.tagName === "INPUT" && isCheaplyInteractableAttr(active)) ? active : null;
      if (focusCandidate) {
        if (isPasswordInput(focusCandidate)) {
          if (visibleSet.has(focusCandidate) || isVisuallyVisible(focusCandidate)) {
            focusedKind = "password";
            focusedRectCss = viewportRectCss(focusCandidate);
          }
        } else if (
          focusCandidate === userEl ||
          hasStrongUsernameSignal(focusCandidate) ||
          (passEl && isPlausibleUsernameInput(focusCandidate) && sameContainer(focusCandidate, passEl))
        ) {
          if (visibleSet.has(focusCandidate) || isVisuallyVisible(focusCandidate)) {
            focusedKind = "username";
            focusedRectCss = viewportRectCss(focusCandidate);
          }
        }
      }

      return {
        userEl: userEl,
        passEl: passEl,
        hasUsername: Boolean(userEl),
        hasPassword: Boolean(passEl),
        formMode: formMode,
        focusedKind: focusedKind,
        focusedRectCss: focusedRectCss
      };
    }

    function isUsableCachedInput(el, triggerForm) {
      if (!el || el.isConnected === false) return false;
      if (!isCheaplyInteractableAttr(el)) return false;
      if (triggerForm && triggerForm.tagName === "FORM" && !isInForm(el, triggerForm)) {
        return false;
      }
      return true;
    }

    function captureCurrentCredentials(triggerForm) {
      try {
        let passEl = null;
        let userEl = null;
        let formMode = cachedFormMode;
        const hasForm = Boolean(triggerForm && triggerForm.tagName === "FORM");

        if (hasForm) {
          const formInputs = triggerForm.querySelectorAll("input");
          let firstPass = null;
          let nonEmptyPass = null;
          let firstStrong = null;
          let nonEmptyStrong = null;
          let firstPlausible = null;
          let nonEmptyPlausible = null;

          for (let i = 0; i < formInputs.length; i++) {
            const el = formInputs[i];
            if (!isCheaplyInteractableAttr(el)) continue;
            if (isPasswordInput(el)) {
              if (!firstPass) firstPass = el;
              if (!nonEmptyPass && (el.value || "").length > 0) nonEmptyPass = el;
            } else if (isPlausibleUsernameInput(el)) {
              const hasVal = (el.value || "").trim().length > 0;
              if (hasStrongUsernameSignal(el)) {
                if (!firstStrong) firstStrong = el;
                if (!nonEmptyStrong && hasVal) nonEmptyStrong = el;
              }
              if (!firstPlausible) firstPlausible = el;
              if (!nonEmptyPlausible && hasVal) nonEmptyPlausible = el;
            }
          }

          if (isUsableCachedInput(cachedPassEl, triggerForm) && isPasswordInput(cachedPassEl) && (cachedPassEl.value || "").length > 0) {
            passEl = cachedPassEl;
          } else if (isUsableCachedInput(lastFocusedPassEl, triggerForm) && isPasswordInput(lastFocusedPassEl) && (lastFocusedPassEl.value || "").length > 0) {
            passEl = lastFocusedPassEl;
          } else {
            passEl = nonEmptyPass || firstPass;
          }

          if (cachedUserEl !== passEl && isUsableCachedInput(cachedUserEl, triggerForm) && (cachedUserEl.value || "").trim().length > 0) {
            userEl = cachedUserEl;
          } else if (lastFocusedUserEl !== passEl && isUsableCachedInput(lastFocusedUserEl, triggerForm) && (lastFocusedUserEl.value || "").trim().length > 0) {
            userEl = lastFocusedUserEl;
          } else {
            userEl = nonEmptyStrong || (passEl ? nonEmptyPlausible : null) || firstStrong || (passEl ? firstPlausible : null);
          }

          if (passEl) {
            formMode = userEl ? "login" : "password-step";
          } else if (userEl) {
            formMode = "username-step";
          } else {
            formMode = "none";
          }
        }

        if (!passEl && isUsableCachedInput(cachedPassEl, triggerForm) && isPasswordInput(cachedPassEl)) {
          passEl = cachedPassEl;
        }
        if (!passEl && isUsableCachedInput(lastFocusedPassEl, triggerForm) && isPasswordInput(lastFocusedPassEl)) {
          passEl = lastFocusedPassEl;
        }

        if (!userEl && cachedUserEl !== passEl && isUsableCachedInput(cachedUserEl, triggerForm)) {
          if (passEl || hasStrongUsernameSignal(cachedUserEl)) {
            userEl = cachedUserEl;
          }
        }
        if (!userEl && lastFocusedUserEl !== passEl && isUsableCachedInput(lastFocusedUserEl, triggerForm) && hasStrongUsernameSignal(lastFocusedUserEl)) {
          userEl = lastFocusedUserEl;
        }
        if (
          !userEl &&
          passEl &&
          lastFocusedInput !== passEl &&
          isUsableCachedInput(lastFocusedInput, triggerForm) &&
          isPlausibleUsernameInput(lastFocusedInput) &&
          !isPasswordInput(lastFocusedInput) &&
          sameContainer(lastFocusedInput, passEl)
        ) {
          userEl = lastFocusedInput;
        }
        if (
          !userEl &&
          passEl &&
          lastFocusedPlainUserEl !== passEl &&
          isUsableCachedInput(lastFocusedPlainUserEl, triggerForm) &&
          isPlausibleUsernameInput(lastFocusedPlainUserEl) &&
          sameContainer(lastFocusedPlainUserEl, passEl)
        ) {
          userEl = lastFocusedPlainUserEl;
        }

        const passVal = passEl ? (passEl.value || "") : "";
        const userVal = userEl ? (userEl.value || "").trim() : "";

        if (passVal.length > 0) {
          const step = (formMode && formMode !== "none") ? formMode : (userEl ? "login" : "password-step");
          pendingSubmit = {
            username: userVal,
            password: passVal,
            origin: window.location.origin || "",
            step: step
          };
        } else if (
          (formMode === "username-step" || (!passEl && userEl && hasStrongUsernameSignal(userEl))) &&
          userVal.length > 0 &&
          (!pendingSubmit || !pendingSubmit.password)
        ) {
          pendingSubmit = {
            username: userVal,
            password: "",
            origin: window.location.origin || "",
            step: "username-step"
          };
        }
      } catch (_) {}
    }

    function findSubmitControl(target) {
      const el = (target && target.nodeType === 1) ? target : (target && target.parentElement);
      if (!el || !el.closest) return null;
      const btn = el.closest('button, input[type="submit"], input[type="button"], [role="button"]');
      if (!btn) return null;
      if (btn.tagName === "BUTTON") {
        const t = (btn.getAttribute("type") || "submit").toLowerCase();
        return (t === "submit" || t === "button") ? btn : null;
      }
      return btn;
    }

    function attachDocumentListeners(doc) {
      if (!doc || hookedDocs.has(doc)) return;
      hookedDocs.add(doc);

      doc.addEventListener("focusin", function(ev) {
        const target = (ev.composedPath && ev.composedPath()[0]) || ev.target;
        if (!target || target.tagName !== "INPUT") return;
        if (!isCheaplyInteractableAttr(target)) return;
        lastFocusedInput = target;
        if (isPasswordInput(target)) {
          lastFocusedPassEl = target;
          lastFocusedIsLogin = true;
          hasLoginCandidate = true;
        } else if (hasStrongUsernameSignal(target)) {
          lastFocusedUserEl = target;
          lastFocusedIsLogin = true;
          hasLoginCandidate = true;
        } else if (isPlausibleUsernameInput(target)) {
          lastFocusedPlainUserEl = target;
          lastFocusedIsLogin = false;
        } else {
          lastFocusedIsLogin = false;
        }
      }, { capture: true, passive: true });

      doc.addEventListener("submit", function(ev) {
        const target = (ev.composedPath && ev.composedPath()[0]) || ev.target;
        if (!hasLoginCandidate && !lastFocusedIsLogin) {
          if (!target || target.tagName !== "FORM") return;
          if (!target.querySelector || !target.querySelector(LOGIN_FORM_SELECTOR)) return;
        }
        captureCurrentCredentials(target);
      }, true);

      doc.addEventListener("click", function(ev) {
        if (!hasLoginCandidate && !lastFocusedIsLogin) return;
        const target = (ev.composedPath && ev.composedPath()[0]) || ev.target;
        const btn = findSubmitControl(target);
        if (btn) {
          captureCurrentCredentials(btn.form || (target && target.form) || null);
        }
      }, { capture: true, passive: true });

      doc.addEventListener("keydown", function(ev) {
        if (ev.key !== "Enter") return;
        if (!hasLoginCandidate && !lastFocusedIsLogin) return;
        const target = (ev.composedPath && ev.composedPath()[0]) || ev.target;
        if (target && target.tagName === "INPUT" && !isSearchOrNonLoginInput(target)) {
          captureCurrentCredentials(target.form || null);
        }
      }, { capture: true, passive: true });
    }

    attachDocumentListeners(document);

    function updateCache(state) {
      cachedSummary = state;
      cachedUserEl = state.userEl || null;
      cachedPassEl = state.passEl || null;
      cachedFormMode = state.formMode || "none";
      hasLoginCandidate = Boolean(cachedPassEl || cachedUserEl);

      if (lastFocusedInput && lastFocusedInput.isConnected === false) {
        lastFocusedInput = null;
        lastFocusedIsLogin = false;
      }
      if (lastFocusedUserEl && lastFocusedUserEl.isConnected === false) {
        lastFocusedUserEl = null;
      }
      if (lastFocusedPassEl && lastFocusedPassEl.isConnected === false) {
        lastFocusedPassEl = null;
      }
      if (lastFocusedPlainUserEl && lastFocusedPlainUserEl.isConnected === false) {
        lastFocusedPlainUserEl = null;
      }
      if (!hasLoginCandidate) {
        lastFocusedIsLogin = false;
      }
    }

    function probe(drainSubmit) {
      const state = classifyForm();
      updateCache(state);
      let drained = null;
      if (drainSubmit === true && pendingSubmit) {
        drained = pendingSubmit;
        pendingSubmit = null;
      }
      return JSON.stringify({
        url: window.location.href || "",
        hasUsername: state.hasUsername,
        hasPassword: state.hasPassword,
        formMode: state.formMode,
        focusedKind: state.focusedKind,
        focusedRectCss: state.focusedRectCss,
        pendingSubmit: drained
      });
    }

    const api = Object.freeze({
      v: 1,
      probe: probe,
      classify: classifyForm,
      deepActiveElement: deepActiveElement,
      hasCached: function() { return Boolean(cachedSummary); }
    });

    try {
      Object.defineProperty(globalThis, "__astralisAutofill", {
        value: api,
        writable: false,
        configurable: false,
        enumerable: false
      });
    } catch (_) {
      globalThis.__astralisAutofill = api;
    }
  } catch (_) {}
})();"##;

const AUTOFILL_PROBE_FALLBACK_JS: &str = r##"try {
  if (globalThis.__astralisAutofill && typeof globalThis.__astralisAutofill.probe === "function") {
    return globalThis.__astralisAutofill.probe(__drain);
  }
  const passEl = document.querySelector('input[type="password"]:not([disabled]):not([readonly]):not([hidden])');
  const userEl = document.querySelector('input[type="email"]:not([disabled]):not([readonly]):not([hidden]), input[autocomplete*="username" i]:not([disabled]):not([readonly]):not([hidden])');
  const hasPassword = Boolean(passEl);
  const hasUsername = Boolean(userEl);
  const formMode = hasPassword ? (hasUsername ? "login" : "password-step") : (hasUsername ? "username-step" : "none");
  return JSON.stringify({
    url: window.location.href || "",
    hasUsername: hasUsername,
    hasPassword: hasPassword,
    formMode: formMode,
    focusedKind: "none",
    focusedRectCss: null,
    pendingSubmit: null
  });
} catch (_e) {
  return JSON.stringify({
    url: "",
    hasUsername: false,
    hasPassword: false,
    formMode: "none",
    focusedKind: "none",
    focusedRectCss: null,
    pendingSubmit: null
  });
}"##;

const AUTOFILL_FILL_BODY_JS: &str = r##"try {
  const MAX_DEPTH = 10;
  const MAX_SHADOW_SCAN = 2500;
  const MAX_INPUTS = 128;
  const RE_NON_LOGIN = /\b(search|query|filter|keyword|find|lookup|captcha|recaptcha|hcaptcha|otp|totp|one[-_]?time|2fa|mfa|verification[-_ ]?code|security[-_ ]?code|promo|coupon|voucher|zip|postal|cvv|cvc|card[-_ ]?number)\b/i;
  const RE_USER_SIGNAL = /(email|e-mail|user(name)?|userid|log[-_ ]?in|sign[-_ ]?in|account|identifier|handle|member)/i;

  function getWin(el) {
    return (el && el.ownerDocument && el.ownerDocument.defaultView) || window;
  }

  function getFieldMeta(el) {
    return [
      el.getAttribute && el.getAttribute("name"),
      el.id,
      el.getAttribute && el.getAttribute("placeholder"),
      el.getAttribute && el.getAttribute("aria-label"),
      el.getAttribute && el.getAttribute("autocomplete"),
      el.getAttribute && el.getAttribute("data-testid")
    ].filter(Boolean).join(" ");
  }

  function isCheaplyInteractableAttr(el) {
    if (!el || el.tagName !== "INPUT") return false;
    if (el.isConnected === false || el.disabled || el.readOnly || el.hidden) return false;
    const t = (el.type || "text").toLowerCase();
    if (t !== "password" && t !== "email" && t !== "text" && t !== "tel") return false;
    if (el.getAttribute && el.getAttribute("aria-hidden") === "true") return false;
    if (el.closest && el.closest('[hidden], [inert], [aria-hidden="true"]')) return false;
    return true;
  }

  function isVisuallyVisible(el) {
    const win = getWin(el);
    let style = null;
    try { style = win.getComputedStyle(el); } catch (_) {}
    if (style) {
      if (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse") return false;
      const op = parseFloat(style.opacity);
      if (!Number.isNaN(op) && op <= 0.0) return false;
    }
    let rect = null;
    try { rect = el.getBoundingClientRect(); } catch (_) {}
    if (!rect || rect.width < 2 || rect.height < 2) return false;
    if (el.tabIndex < 0 && (rect.right < 0 || rect.bottom < 0 || (style && parseFloat(style.opacity) < 0.05))) return false;
    return true;
  }

  function isVisibleInteractable(el) {
    return isCheaplyInteractableAttr(el) && isVisuallyVisible(el);
  }

  function isPasswordInput(el) {
    if (!el || (el.type || "").toLowerCase() !== "password") return false;
    const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
    if (ac.indexOf("one-time-code") !== -1) return false;
    if (ac.indexOf("password") !== -1) return true;
    return !RE_NON_LOGIN.test(getFieldMeta(el));
  }

  function isSearchOrNonLoginInput(el) {
    const t = (el.type || "text").toLowerCase();
    if (t === "search") return true;
    const role = ((el.getAttribute && el.getAttribute("role")) || "").toLowerCase();
    if (role === "searchbox") return true;
    const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
    if (ac.indexOf("one-time-code") !== -1 || /\bcc-/.test(ac)) return true;
    if (/\b(username|email|current-password|new-password)\b/.test(ac)) return false;
    return RE_NON_LOGIN.test(getFieldMeta(el));
  }

  function hasStrongUsernameSignal(el) {
    const t = (el.type || "text").toLowerCase();
    if (t !== "email" && t !== "text" && t !== "tel") return false;
    if (isSearchOrNonLoginInput(el)) return false;
    if (t === "email") return true;
    const ac = ((el.getAttribute && el.getAttribute("autocomplete")) || "").toLowerCase();
    if (/\b(username|email)\b/.test(ac)) return true;
    return RE_USER_SIGNAL.test(getFieldMeta(el));
  }

  function isPlausibleUsernameInput(el) {
    const t = (el.type || "text").toLowerCase();
    if (t !== "email" && t !== "text" && t !== "tel") return false;
    return !isSearchOrNonLoginInput(el);
  }

  function deepActiveElement() {
    let cur = document.activeElement;
    let depth = 0;
    while (cur && depth < MAX_DEPTH) {
      depth++;
      if (cur.shadowRoot && cur.shadowRoot.activeElement) {
        cur = cur.shadowRoot.activeElement;
        continue;
      }
      if (cur.tagName === "IFRAME") {
        try {
          if (cur.contentDocument && cur.contentDocument.activeElement) {
            cur = cur.contentDocument.activeElement;
            continue;
          }
        } catch (_) {}
      }
      break;
    }
    return cur || null;
  }

  function sameContainer(a, b) {
    if (!a || !b || a.ownerDocument !== b.ownerDocument) return false;
    if (a.form && b.form) return a.form === b.form;
    if (a.form || b.form) {
      const form = a.form || b.form;
      let cur = a.form ? b : a;
      let hops = 0;
      while (cur && hops < 10) {
        if (cur === form) return true;
        cur = cur.parentNode || cur.host;
        hops++;
      }
      return false;
    }
    const aAnc = new Set();
    let curA = a.parentNode || a.host;
    let stepsA = 0;
    while (curA && stepsA < 8) {
      if (curA === a.ownerDocument.body || curA === a.ownerDocument.documentElement) break;
      aAnc.add(curA);
      curA = curA.parentNode || curA.host;
      stepsA++;
    }
    let curB = b.parentNode || b.host;
    let stepsB = 0;
    while (curB && stepsB < 8) {
      if (curB === b.ownerDocument.body || curB === b.ownerDocument.documentElement) break;
      if (aAnc.has(curB)) return true;
      curB = curB.parentNode || curB.host;
      stepsB++;
    }
    return false;
  }

  function collectInputs(rootDoc) {
    const rawPass = [];
    const rawStrongUser = [];
    const rawPlainText = [];
    let scanned = 0;
    let order = 0;
    function walk(root, depth) {
      if (!root || depth > MAX_DEPTH) return;
      try {
        const inputs = root.querySelectorAll("input");
        for (let i = 0; i < inputs.length; i++) {
          const inp = inputs[i];
          if (!isCheaplyInteractableAttr(inp)) continue;
          const t = (inp.type || "text").toLowerCase();
          if (t === "password") {
            if (rawPass.length < MAX_INPUTS && isPasswordInput(inp)) {
              rawPass.push({ el: inp, order: order++ });
            }
          } else if (!isSearchOrNonLoginInput(inp)) {
            if (hasStrongUsernameSignal(inp)) {
              if (rawStrongUser.length < MAX_INPUTS) rawStrongUser.push({ el: inp, order: order++ });
            } else if (rawPlainText.length < MAX_INPUTS) {
              rawPlainText.push({ el: inp, order: order++ });
            }
          }
        }
      } catch (_) {}
      try {
        const frames = root.querySelectorAll("iframe");
        for (let i = 0; i < frames.length; i++) {
          try {
            if (frames[i].contentDocument) walk(frames[i].contentDocument, depth + 1);
          } catch (_) {}
        }
      } catch (_) {}
      try {
        const all = root.querySelectorAll("*");
        const limit = Math.min(all.length, MAX_SHADOW_SCAN - scanned);
        for (let i = 0; i < limit; i++) {
          scanned++;
          if (all[i] && all[i].shadowRoot) walk(all[i].shadowRoot, depth + 1);
        }
      } catch (_) {}
    }
    walk(rootDoc, 0);
    if (rawPass.length === 0 && rawStrongUser.length === 0) return [];

    const visibleEntries = [];
    const visiblePass = [];
    for (let i = 0; i < rawPass.length; i++) {
      if (isVisuallyVisible(rawPass[i].el)) {
        visiblePass.push(rawPass[i].el);
        visibleEntries.push(rawPass[i]);
      }
    }
    for (let i = 0; i < rawStrongUser.length; i++) {
      if (isVisuallyVisible(rawStrongUser[i].el)) {
        visibleEntries.push(rawStrongUser[i]);
      }
    }
    if (visiblePass.length > 0 && rawPlainText.length > 0) {
      for (let i = 0; i < rawPlainText.length; i++) {
        const item = rawPlainText[i];
        let pairedWithPass = false;
        for (let j = 0; j < visiblePass.length; j++) {
          if (sameContainer(item.el, visiblePass[j])) {
            pairedWithPass = true;
            break;
          }
        }
        if (pairedWithPass && isVisuallyVisible(item.el)) {
          visibleEntries.push(item);
        }
      }
    }
    visibleEntries.sort(function(a, b) { return a.order - b.order; });
    const out = [];
    const maxOut = Math.min(visibleEntries.length, MAX_INPUTS);
    for (let i = 0; i < maxOut; i++) {
      out.push(visibleEntries[i].el);
    }
    return out;
  }

  function findPairedUsername(passEl, otherInputs, allInputs, active) {
    const candidates = [];
    for (let i = 0; i < otherInputs.length; i++) {
      const el = otherInputs[i];
      if (!isPlausibleUsernameInput(el)) continue;
      if (passEl.form && el.form) {
        if (el.form === passEl.form) candidates.push(el);
      } else if (sameContainer(el, passEl)) {
        candidates.push(el);
      }
    }
    if (candidates.length === 0) return null;
    if (active && candidates.indexOf(active) !== -1) return active;
    const passIdx = allInputs.indexOf(passEl);
    let strongBefore = null;
    let anyBefore = null;
    let strongAny = null;
    for (let i = 0; i < candidates.length; i++) {
      const el = candidates[i];
      const strong = hasStrongUsernameSignal(el);
      let precedes = false;
      try {
        const pos = el.compareDocumentPosition(passEl);
        precedes = (pos & 1) ? (allInputs.indexOf(el) < passIdx) : Boolean(pos & 4);
      } catch (_) {
        precedes = allInputs.indexOf(el) < passIdx;
      }
      if (strong && precedes) strongBefore = el;
      if (precedes) anyBefore = el;
      if (strong && !strongAny) strongAny = el;
    }
    return strongBefore || anyBefore || strongAny || candidates[0];
  }

  function setNativeValue(el, val) {
    if (!el) return false;
    const win = getWin(el);
    const proto = win.HTMLInputElement && win.HTMLInputElement.prototype;
    const desc = proto ? Object.getOwnPropertyDescriptor(proto, "value") : null;
    const setter = desc && desc.set;
    const prev = el.value;
    try { el.focus({ preventScroll: true }); } catch (_) { try { el.focus(); } catch (_) {} }
    if (setter) {
      setter.call(el, val);
    } else {
      el.value = val;
    }
    if (el._valueTracker && typeof el._valueTracker.setValue === "function") {
      try { el._valueTracker.setValue(prev); } catch (_) {}
    }
    try {
      el.dispatchEvent(new win.InputEvent("input", {
        bubbles: true,
        composed: true,
        inputType: "insertReplacementText",
        data: val
      }));
    } catch (_) {
      el.dispatchEvent(new win.Event("input", { bubbles: true, composed: true }));
    }
    el.dispatchEvent(new win.Event("change", { bubbles: true, composed: true }));
    return true;
  }

  function dispatchBlur(el) {
    if (!el) return;
    const win = getWin(el);
    try {
      el.dispatchEvent(new win.FocusEvent("blur", { bubbles: true, composed: true }));
    } catch (_) {
      try {
        el.dispatchEvent(new win.Event("blur", { bubbles: true, composed: true }));
      } catch (_) {}
    }
  }

  const active = deepActiveElement();
  const inputs = collectInputs(document);
  const passInputs = [];
  const otherInputs = [];
  for (let i = 0; i < inputs.length; i++) {
    if (isPasswordInput(inputs[i])) passInputs.push(inputs[i]);
    else otherInputs.push(inputs[i]);
  }

  let passEl = null;
  let userEl = null;
  let formMode = "none";

  if (passInputs.length > 0) {
    if (active && passInputs.indexOf(active) !== -1) {
      passEl = active;
    } else if (active && active.form) {
      passEl = passInputs.find(function(p) { return p.form === active.form; }) || passInputs[0];
    } else {
      passEl = passInputs.find(function(p) {
        const ac = ((p.getAttribute && p.getAttribute("autocomplete")) || "").toLowerCase();
        return ac.indexOf("current-password") !== -1;
      }) || passInputs[0];
    }
    userEl = findPairedUsername(passEl, otherInputs, inputs, active);
    formMode = userEl ? "login" : "password-step";
  } else {
    const strongUsers = otherInputs.filter(hasStrongUsernameSignal);
    if (strongUsers.length > 0) {
      userEl = (active && strongUsers.indexOf(active) !== -1) ? active : strongUsers[0];
      formMode = "username-step";
    }
  }

  // If user explicitly focused a plausible text/email input and requested UsernameOnly, honor it.
  if (!userEl && __mode === "username-only" && active && isVisibleInteractable(active) && isPlausibleUsernameInput(active)) {
    userEl = active;
  }

  let filledUsername = false;
  let filledPassword = false;

  const wantUser = (__mode === "username-only" || __mode === "both") ||
    (__mode === "auto" && (formMode === "login" || formMode === "username-step"));
  const wantPass = (__mode === "password-only" || __mode === "both") ||
    (__mode === "auto" && (formMode === "login" || formMode === "password-step"));

  if (wantUser && userEl && __u.length > 0) {
    filledUsername = setNativeValue(userEl, __u);
    if (wantPass && passEl && __p.length > 0) {
      dispatchBlur(userEl);
    }
  }
  if (wantPass && passEl && __p.length > 0) {
    filledPassword = setNativeValue(passEl, __p);
  }

  return JSON.stringify({
    ok: filledUsername || filledPassword,
    filledUsername: filledUsername,
    filledPassword: filledPassword,
    formMode: formMode
  });
} catch (_e) {
  return JSON.stringify({
    ok: false,
    filledUsername: false,
    filledPassword: false,
    formMode: "none"
  });
}"##;

// ---------------------------------------------------------------------------
// Native egui Widgets (Popover, Compact Top Bar, Focused Popup, Save Bar)
// ---------------------------------------------------------------------------

fn truncate_display(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn page_host_subtitle(url: Option<&Url>) -> String {
    if let Some(u) = url
        && let Some(host) = u.host_str().filter(|h| !h.is_empty())
    {
        return match u.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
    }
    "Current page".to_string()
}

/// 1. Omnibox Key Chip Popover (`egui::Popup::from_toggle_button_response`).
///
/// Displays 1-click Fill entries for matching accounts (showing stored origin badges for eTLD+1
/// subdomain matches and a warning banner on insecure non-loopback `http://` pages), plus a
/// `"Manage passwords…"` footer row.
///
/// Returns `(action, is_open_now)`.
#[allow(clippy::too_many_arguments)]
pub fn render_autofill_popover(
    chip_btn: &Response,
    popup_id: Id,
    page_url: Option<&Url>,
    candidates: &[AutofillCandidate],
    form_mode: AutofillFormMode,
    is_insecure_http: bool,
    has_pending_save: bool,
    colors: ChromeColors,
) -> (AutofillUiAction, bool) {
    let mut action = AutofillUiAction::None;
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

    let subtitle = page_host_subtitle(page_url);

    Popup::from_toggle_button_response(chip_btn)
        .id(popup_id)
        .kind(PopupKind::Menu)
        .align(RectAlign::BOTTOM_END)
        .gap(6.0)
        .width(326.0)
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .frame(popover_frame)
        .show(|ui| {
            rendered_open = true;
            ui.set_width(302.0);
            ui.spacing_mut().item_spacing.y = 8.0;

            // Header
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                icons::inline_icon(ui, Icon::Key, 16.0, colors.accent);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        RichText::new("Passwords")
                            .strong()
                            .size(14.5)
                            .color(colors.text_primary),
                    );
                    ui.label(
                        RichText::new(truncate_display(&subtitle, 36))
                            .size(12.0)
                            .color(colors.text_secondary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        12.0,
                        Vec2::splat(24.0),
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

            if is_insecure_http {
                Frame::NONE
                    .fill(colors.warning.gamma_multiply(0.14))
                    .stroke(Stroke::new(0.9, colors.warning))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            icons::inline_icon(ui, Icon::Warning, 14.0, colors.warning);
                            ui.label(
                                RichText::new(
                                    "Unencrypted HTTP page — autofilling credentials here is not private.",
                                )
                                .small()
                                .color(colors.warning),
                            );
                        });
                    });
            }

            ui.separator();

            if candidates.is_empty() {
                let empty_msg = if has_pending_save {
                    "Use the bar above to save your submitted password for this site."
                } else {
                    "No saved passwords match this site."
                };
                ui.label(
                    RichText::new(empty_msg)
                        .size(12.5)
                        .color(colors.text_secondary),
                );
            } else {
                let mode_hint = match form_mode {
                    AutofillFormMode::Login => "Click an account to fill username & password:",
                    AutofillFormMode::UsernameStep => "Click an account to fill username:",
                    AutofillFormMode::PasswordStep => "Click an account to fill password:",
                    AutofillFormMode::None => "Click an account to attempt autofill:",
                };
                ui.label(RichText::new(mode_hint).small().color(colors.text_muted));

                ScrollArea::vertical()
                    .id_salt("astralis_autofill_popover_scroll")
                    .max_height(230.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        for cand in candidates {
                            let row_h = if cand.is_exact_origin { 36.0 } else { 44.0 };
                            let (row_rect, row_resp) = ui.allocate_exact_size(
                                Vec2::new(ui.available_width(), row_h),
                                Sense::click(),
                            );
                            if row_resp.hovered() || row_resp.is_pointer_button_down_on() {
                                ui.painter().rect_filled(
                                    row_rect,
                                    CornerRadius::same(8),
                                    colors.tab_hover_bg,
                                );
                            }

                            icons::paint_icon(
                                ui.painter(),
                                pos2(row_rect.min.x + 15.0, row_rect.center().y),
                                14.5,
                                Icon::Key,
                                colors.accent,
                            );

                            let text_x = row_rect.min.x + 34.0;
                            let user_display = truncate_display(cand.display_username(), 28);
                            if cand.is_exact_origin {
                                ui.painter().text(
                                    pos2(text_x, row_rect.center().y),
                                    Align2::LEFT_CENTER,
                                    user_display,
                                    FontId::proportional(13.0),
                                    colors.text_primary,
                                );
                            } else {
                                ui.painter().text(
                                    pos2(text_x, row_rect.center().y - 7.5),
                                    Align2::LEFT_CENTER,
                                    user_display,
                                    FontId::proportional(13.0),
                                    colors.text_primary,
                                );
                                let badge = truncate_display(
                                    &format!("from {}", cand.origin_host_label()),
                                    30,
                                );
                                ui.painter().text(
                                    pos2(text_x, row_rect.center().y + 8.5),
                                    Align2::LEFT_CENTER,
                                    badge,
                                    FontId::proportional(11.0),
                                    colors.text_muted,
                                );
                            }

                            ui.painter().text(
                                pos2(row_rect.max.x - 10.0, row_rect.center().y),
                                Align2::RIGHT_CENTER,
                                "Fill",
                                FontId::proportional(11.5),
                                colors.accent,
                            );

                            if row_resp
                                .on_hover_text(format!(
                                    "Autofill '{}' ({})",
                                    cand.display_username(),
                                    cand.origin
                                ))
                                .clicked()
                            {
                                action = AutofillUiAction::FillEntry {
                                    entry_id: cand.entry_id.clone(),
                                    mode: AutofillFillMode::Auto,
                                };
                                close_popup = true;
                            }
                        }
                    });
            }

            ui.separator();

            // Footer: Manage passwords…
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
                14.0,
                Icon::Settings,
                colors.text_secondary,
            );
            ui.painter().text(
                pos2(footer_rect.min.x + 32.0, footer_rect.center().y),
                Align2::LEFT_CENTER,
                "Manage passwords…",
                FontId::proportional(12.5),
                colors.text_primary,
            );
            icons::paint_icon(
                ui.painter(),
                pos2(footer_rect.max.x - 10.0, footer_rect.center().y),
                11.0,
                Icon::ChevronRight,
                colors.text_muted,
            );
            if footer_resp.clicked() {
                action = AutofillUiAction::OpenPasswordsDrawer;
                close_popup = true;
            }
        });

    if close_popup {
        Popup::close_id(&chip_btn.ctx, popup_id);
    }

    (action, rendered_open)
}

/// 2. Compact Top Autofill Bar (`Panel::top("astralis_autofill_bar")`).
///
/// Shown non-blockingly when a login form is detected and matching credentials exist on a
/// trustworthy origin. Offers 1-click `[Fill <username>]` buttons and per-tab+origin dismissal.
pub fn render_autofill_bar(
    ui: &mut Ui,
    candidates: &[AutofillCandidate],
    form_mode: AutofillFormMode,
    colors: ChromeColors,
) -> AutofillUiAction {
    if candidates.is_empty() {
        return AutofillUiAction::None;
    }

    let mut action = AutofillUiAction::None;
    let frame = Frame::default()
        .fill(colors.panel_bg)
        .stroke(Stroke::new(1.0, colors.border))
        .inner_margin(egui::Margin::symmetric(10, 4));

    let prompt_label = match form_mode {
        AutofillFormMode::PasswordStep => "Fill password:",
        AutofillFormMode::UsernameStep => "Fill username:",
        _ => "Autofill login:",
    };

    Panel::top("astralis_autofill_bar")
        .frame(frame)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                icons::inline_icon(ui, Icon::Key, 14.0, colors.accent);
                ui.label(
                    RichText::new(prompt_label)
                        .small()
                        .strong()
                        .color(colors.text_primary),
                );

                for (idx, cand) in candidates.iter().take(3).enumerate() {
                    let user_short = truncate_display(cand.display_username(), 26);
                    let btn_label = if cand.is_exact_origin {
                        format!("Fill {user_short}")
                    } else {
                        format!(
                            "Fill {user_short} ({})",
                            truncate_display(&cand.origin_host_label(), 18)
                        )
                    };
                    let is_primary = idx == 0;
                    let btn = Button::new(RichText::new(btn_label).small().color(if is_primary {
                        colors.accent
                    } else {
                        colors.text_primary
                    }))
                    .fill(if is_primary {
                        colors.accent.gamma_multiply(0.16)
                    } else {
                        colors.input_bg
                    })
                    .stroke(Stroke::new(
                        1.0,
                        if is_primary {
                            colors.accent
                        } else {
                            colors.border
                        },
                    ))
                    .corner_radius(CornerRadius::same(7))
                    .min_size(Vec2::new(0.0, 22.0));

                    if ui
                        .add(btn)
                        .on_hover_text(format!("Autofill from {}", cand.origin))
                        .clicked()
                    {
                        action = AutofillUiAction::FillEntry {
                            entry_id: cand.entry_id.clone(),
                            mode: AutofillFillMode::Auto,
                        };
                    }
                }

                if candidates.len() > 3 {
                    let extra = candidates.len() - 3;
                    if ui
                        .add(
                            Button::new(
                                RichText::new(format!("+{extra} more…"))
                                    .small()
                                    .color(colors.text_secondary),
                            )
                            .fill(colors.input_bg)
                            .stroke(Stroke::new(0.75, colors.border))
                            .corner_radius(CornerRadius::same(7))
                            .min_size(Vec2::new(0.0, 22.0)),
                        )
                        .clicked()
                    {
                        action = AutofillUiAction::OpenPasswordsDrawer;
                    }
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        11.5,
                        Vec2::splat(22.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Dismiss autofill bar for this site",
                    )
                    .clicked()
                    {
                        action = AutofillUiAction::DismissAutofillBar;
                    }

                    if ui
                        .add(
                            Button::new(
                                RichText::new("Manage…")
                                    .small()
                                    .color(colors.text_secondary),
                            )
                            .frame_when_inactive(false)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(0.0, 22.0)),
                        )
                        .clicked()
                    {
                        action = AutofillUiAction::OpenPasswordsDrawer;
                    }
                });
            });
        });

    action
}

/// 3. Focused-Input Floating Suggestion Popup (`Area`, `Order::Foreground`).
///
/// Anchors directly beneath the focused login input using Servo's `InputMethodControl::position()`
/// (device pixels converted via `pixels_per_point`) or fallback CSS rect.
///
/// Returns `(action, Some(popup_rect))` so `BrowserChrome` / `app.rs` can route pointer hits
/// inside `popup_rect` to `egui` rather than forwarding them to Servo.
#[allow(clippy::too_many_arguments)]
pub fn render_focused_input_popup(
    ctx: &Context,
    webview_rect: Rect,
    anchor_device_px: Option<[i32; 4]>,
    anchor_css: Option<FocusedInputRectCss>,
    focused_kind: FocusedInputKind,
    candidates: &[AutofillCandidate],
    is_insecure_http: bool,
    colors: ChromeColors,
) -> (AutofillUiAction, Option<Rect>) {
    if candidates.is_empty() {
        return (AutofillUiAction::None, None);
    }

    let ppp = ctx.pixels_per_point().max(0.1);
    let input_rect_pts = if let Some([min_x, min_y, max_x, max_y]) = anchor_device_px {
        Rect::from_min_max(
            pos2(
                webview_rect.min.x + min_x as f32 / ppp,
                webview_rect.min.y + min_y as f32 / ppp,
            ),
            pos2(
                webview_rect.min.x + max_x as f32 / ppp,
                webview_rect.min.y + max_y as f32 / ppp,
            ),
        )
    } else if let Some(css) = anchor_css {
        Rect::from_min_size(
            pos2(webview_rect.min.x + css.x, webview_rect.min.y + css.y),
            Vec2::new(css.width, css.height),
        )
    } else {
        return (AutofillUiAction::None, None);
    };

    let viewport = ctx.content_rect().shrink(4.0);
    let popup_w = input_rect_pts.width().clamp(240.0, 320.0);
    let est_h = (candidates.len().min(5) as f32) * 38.0 + if is_insecure_http { 96.0 } else { 58.0 };

    let below_y = input_rect_pts.max.y + 4.0;
    let anchor_y = if below_y + est_h <= viewport.max.y {
        below_y
    } else {
        (input_rect_pts.min.y - est_h - 4.0).max(viewport.min.y)
    };
    let anchor_x = input_rect_pts
        .min
        .x
        .clamp(viewport.min.x, (viewport.max.x - popup_w).max(viewport.min.x));

    let mut action = AutofillUiAction::None;
    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        action = AutofillUiAction::DismissFocusedPopup;
    }

    let popup_frame = Frame::NONE
        .fill(colors.panel_bg)
        .stroke(Stroke::new(1.0, colors.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(6, 6))
        .shadow(Shadow {
            offset: [0, 6],
            blur: 16,
            spread: 0,
            color: Color32::from_black_alpha(120),
        });

    let header_label = match focused_kind {
        FocusedInputKind::Password => "Fill saved password",
        FocusedInputKind::Username => "Fill saved account",
        FocusedInputKind::None => "Saved passwords",
    };

    let area_resp = Area::new(Id::unique("astralis_autofill_focused_popup"))
        .order(Order::Foreground)
        .fixed_pos(pos2(anchor_x, anchor_y))
        .constrain_to(viewport)
        .interactable(true)
        .show(ctx, |ui| {
            popup_frame.show(ui, |ui| {
                ui.set_width(popup_w);
                ui.spacing_mut().item_spacing.y = 4.0;

                ui.horizontal(|ui| {
                    icons::inline_icon(ui, Icon::Key, 13.0, colors.accent);
                    ui.label(
                        RichText::new(header_label)
                            .small()
                            .strong()
                            .color(colors.text_secondary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::icon_button_with_tooltip(
                            ui,
                            Icon::Close,
                            11.0,
                            Vec2::splat(20.0),
                            colors.text_muted,
                            colors.tab_hover_bg,
                            true,
                            "Dismiss (Esc)",
                        )
                        .clicked()
                        {
                            action = AutofillUiAction::DismissFocusedPopup;
                        }
                    });
                });

                if is_insecure_http {
                    ui.horizontal(|ui| {
                        icons::inline_icon(ui, Icon::Warning, 12.5, colors.warning);
                        ui.label(
                            RichText::new("Unencrypted HTTP site")
                                .small()
                                .color(colors.warning),
                        );
                    });
                }

                for cand in candidates.iter().take(5) {
                    let row_h = if cand.is_exact_origin { 32.0 } else { 40.0 };
                    let (row_rect, row_resp) = ui.allocate_exact_size(
                        Vec2::new(ui.available_width(), row_h),
                        Sense::click(),
                    );
                    if row_resp.hovered() || row_resp.is_pointer_button_down_on() {
                        ui.painter().rect_filled(
                            row_rect,
                            CornerRadius::same(7),
                            colors.tab_hover_bg,
                        );
                    }
                    icons::paint_icon(
                        ui.painter(),
                        pos2(row_rect.min.x + 12.0, row_rect.center().y),
                        13.0,
                        Icon::Key,
                        colors.accent,
                    );
                    let text_x = row_rect.min.x + 28.0;
                    let user_text = truncate_display(cand.display_username(), 26);
                    if cand.is_exact_origin {
                        ui.painter().text(
                            pos2(text_x, row_rect.center().y),
                            Align2::LEFT_CENTER,
                            user_text,
                            FontId::proportional(12.5),
                            colors.text_primary,
                        );
                    } else {
                        ui.painter().text(
                            pos2(text_x, row_rect.center().y - 6.5),
                            Align2::LEFT_CENTER,
                            user_text,
                            FontId::proportional(12.5),
                            colors.text_primary,
                        );
                        ui.painter().text(
                            pos2(text_x, row_rect.center().y + 7.5),
                            Align2::LEFT_CENTER,
                            truncate_display(&cand.origin_host_label(), 26),
                            FontId::proportional(10.5),
                            colors.text_muted,
                        );
                    }
                    ui.painter().text(
                        pos2(row_rect.max.x - 8.0, row_rect.center().y),
                        Align2::RIGHT_CENTER,
                        "Fill",
                        FontId::proportional(11.0),
                        colors.accent,
                    );

                    if row_resp.clicked() {
                        action = AutofillUiAction::FillEntry {
                            entry_id: cand.entry_id.clone(),
                            mode: AutofillFillMode::Auto,
                        };
                    }
                }

                ui.separator();

                let (footer_rect, footer_resp) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
                if footer_resp.hovered() || footer_resp.is_pointer_button_down_on() {
                    ui.painter().rect_filled(
                        footer_rect,
                        CornerRadius::same(6),
                        colors.tab_hover_bg,
                    );
                }
                ui.painter().text(
                    pos2(footer_rect.min.x + 8.0, footer_rect.center().y),
                    Align2::LEFT_CENTER,
                    "Manage passwords…",
                    FontId::proportional(11.5),
                    colors.text_secondary,
                );
                icons::paint_icon(
                    ui.painter(),
                    pos2(footer_rect.max.x - 10.0, footer_rect.center().y),
                    10.0,
                    Icon::ChevronRight,
                    colors.text_muted,
                );
                if footer_resp.clicked() {
                    action = AutofillUiAction::OpenPasswordsDrawer;
                }
            });
        });

    (action, Some(area_resp.response.rect))
}

/// 4. Save / Update Password Bar (`Panel::top("astralis_save_password_bar")`).
///
/// Must NEVER be rendered in incognito mode. Allows editing the username before saving or updating,
/// permanently blocking the origin via `"Never for this site"`, or dismissing without saving.
pub fn render_save_password_bar(
    ui: &mut Ui,
    prompt: &mut PendingSavePrompt,
    colors: ChromeColors,
) -> AutofillUiAction {
    let mut action = AutofillUiAction::None;
    let frame = Frame::default()
        .fill(colors.panel_bg)
        .stroke(Stroke::new(1.0, colors.accent.lerp_to_gamma(colors.border, 0.45)))
        .inner_margin(egui::Margin::symmetric(10, 5));

    let (heading, primary_btn_label) = match prompt.mode {
        SavePromptMode::Save => (
            format!("Save password for {}?", truncate_display(&prompt.host_display, 32)),
            "Save",
        ),
        SavePromptMode::Update { .. } => (
            format!("Update password for {}?", truncate_display(&prompt.host_display, 32)),
            "Update",
        ),
    };

    Panel::top("astralis_save_password_bar")
        .frame(frame)
        .show(ui, |ui| {
            if ui.input(|i| i.key_pressed(Key::Escape)) {
                action = AutofillUiAction::DismissSavePrompt;
            }
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                icons::inline_icon(ui, Icon::Key, 15.0, colors.accent);
                ui.label(
                    RichText::new(heading)
                        .small()
                        .strong()
                        .color(colors.text_primary),
                );

                ui.add(
                    TextEdit::singleline(&mut prompt.username)
                        .id(Id::unique("astralis_save_pw_username"))
                        .desired_width(165.0)
                        .hint_text("Username"),
                );

                let pw_preview = if prompt.show_password {
                    truncate_display(&prompt.password, 20)
                } else {
                    "••••••••".to_string()
                };
                if ui
                    .add(
                        Button::new(
                            RichText::new(pw_preview)
                                .monospace()
                                .small()
                                .color(colors.text_secondary),
                        )
                        .fill(colors.input_bg)
                        .stroke(Stroke::new(0.75, colors.border))
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(68.0, 22.0)),
                    )
                    .on_hover_text(if prompt.show_password {
                        "Hide password"
                    } else {
                        "Show password"
                    })
                    .clicked()
                {
                    prompt.show_password = !prompt.show_password;
                }

                let confirm_btn = Button::new(
                    RichText::new(primary_btn_label)
                        .small()
                        .strong()
                        .color(colors.accent),
                )
                .fill(colors.accent.gamma_multiply(0.18))
                .stroke(Stroke::new(1.0, colors.accent))
                .corner_radius(CornerRadius::same(7))
                .min_size(Vec2::new(62.0, 22.0));
                if ui.add(confirm_btn).clicked() {
                    action = AutofillUiAction::ConfirmSavePassword;
                }

                if ui
                    .add(
                        Button::new(
                            RichText::new("Never for this site")
                                .small()
                                .color(colors.text_secondary),
                        )
                        .fill(colors.input_bg)
                        .stroke(Stroke::new(0.75, colors.border))
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(0.0, 22.0)),
                    )
                    .clicked()
                {
                    action = AutofillUiAction::NeverSaveForOrigin(prompt.origin.clone());
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::icon_button_with_tooltip(
                        ui,
                        Icon::Close,
                        11.5,
                        Vec2::splat(22.0),
                        colors.text_muted,
                        colors.tab_hover_bg,
                        true,
                        "Not now (Esc)",
                    )
                    .clicked()
                    {
                        action = AutofillUiAction::DismissSavePrompt;
                    }

                    if ui
                        .add(
                            Button::new(
                                RichText::new("Not now")
                                    .small()
                                    .color(colors.text_muted),
                            )
                            .frame_when_inactive(false)
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(0.0, 22.0)),
                        )
                        .clicked()
                    {
                        action = AutofillUiAction::DismissSavePrompt;
                    }
                });
            });
        });

    action
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_entry(url: &str, username: &str, password: &str) -> PasswordEntry {
        PasswordEntry {
            id: String::new(),
            title: String::new(),
            origin: String::new(),
            url: url.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            totp_secret: None,
            notes: String::new(),
            tags: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn safe_js_string_escapes_script_delimiters_and_line_separators() {
        let raw = "p@ss</script>&'\n\u{2028}\u{2029}\"\\";
        let escaped = safe_js_string(raw);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('&'));
        assert!(!escaped.contains('\u{2028}'));
        assert!(!escaped.contains('\u{2029}'));
        assert!(escaped.contains("\\u003c/script\\u003e"));
        assert!(escaped.contains("\\u0026"));
        assert!(escaped.contains("\\u2028"));
        assert!(escaped.contains("\\u2029"));
        // Round-trips cleanly via JSON parser back to exact original string.
        let decoded: String = serde_json::from_str(&escaped).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn probe_and_fill_outcome_json_parsing_and_formatting() {
        let probe_json = r#"{
            "url": "https://auth.example.com/login",
            "hasUsername": true,
            "hasPassword": true,
            "formMode": "login",
            "focusedKind": "password",
            "focusedRectCss": { "x": 120.5, "y": 240.0, "width": 280.0, "height": 42.0 },
            "pendingSubmit": {
                "username": "alice@example.com",
                "password": "s3cr3t-password",
                "origin": "https://auth.example.com",
                "step": "login"
            }
        }"#;
        let parsed = parse_probe_result_json(probe_json).expect("valid probe JSON");
        assert_eq!(parsed.url, "https://auth.example.com/login");
        assert!(parsed.has_username);
        assert!(parsed.has_password);
        assert_eq!(parsed.form_mode, AutofillFormMode::Login);
        assert_eq!(parsed.focused_kind, FocusedInputKind::Password);
        let rect = parsed.focused_rect_css.expect("rect present");
        assert_eq!(rect.width, 280.0);
        let pending = parsed.pending_submit.as_ref().expect("pendingSubmit present");
        assert_eq!(pending.username, "alice@example.com");
        assert_eq!(pending.password, "s3cr3t-password");
        // Verify Debug redaction on PendingSubmittedCreds
        let dbg = format!("{pending:?}");
        assert!(!dbg.contains("s3cr3t-password"));
        assert!(!dbg.contains("alice@example.com"));
        assert!(dbg.contains("[REDACTED]"));

        // Invalid JSON fails cleanly without panic.
        assert!(parse_probe_result_json("not-json").is_none());

        // Fill outcome parsing & user-facing formatting.
        let fill_both = parse_fill_outcome_json(
            r#"{"ok":true,"filledUsername":true,"filledPassword":true,"formMode":"login"}"#,
        )
        .unwrap();
        let (msg, warn) = format_fill_outcome_message(&fill_both, "alice");
        assert!(!warn);
        assert!(msg.contains("username & password"));

        let fill_none = parse_fill_outcome_json(
            r#"{"ok":false,"filledUsername":false,"filledPassword":false,"formMode":"none"}"#,
        )
        .unwrap();
        let (msg_none, warn_none) = format_fill_outcome_message(&fill_none, "alice");
        assert!(warn_none);
        assert!(msg_none.contains("No visible login form"));
    }

    #[test]
    fn classify_submitted_credentials_handles_save_update_incognito_blocklist_and_two_step() {
        let mut vault = Vault::new();
        let existing_id = vault.add_password(test_entry(
            "https://app.example.com/login",
            "alice@example.com",
            "old-password-123",
        ));
        let login_url = Url::parse("https://app.example.com/login").unwrap();
        let now = Instant::now();

        let creds_same = PendingSubmittedCreds {
            username: "alice@example.com".to_string(),
            password: "old-password-123".to_string(),
            origin: "https://app.example.com".to_string(),
            step: "login".to_string(),
        };
        // Identical credential already in vault -> suppressed.
        assert!(
            classify_submitted_credentials(&vault, &login_url, &creds_same, None, false, false, now)
                .is_none()
        );

        // Changed password for existing (origin, username) -> Update prompt.
        let creds_rotated = PendingSubmittedCreds {
            username: "alice@example.com".to_string(),
            password: "new-password-456".to_string(),
            origin: "https://app.example.com".to_string(),
            step: "login".to_string(),
        };
        let update_prompt = classify_submitted_credentials(
            &vault,
            &login_url,
            &creds_rotated,
            None,
            false,
            false,
            now,
        )
        .expect("should offer Update prompt");
        assert_eq!(
            update_prompt.mode,
            SavePromptMode::Update {
                existing_id: existing_id.clone()
            }
        );
        // Debug must redact secrets on PendingSavePrompt.
        let dbg = format!("{update_prompt:?}");
        assert!(!dbg.contains("new-password-456"));
        assert!(!dbg.contains("alice@example.com"));

        // Incognito strictly suppresses ALL save/update prompts.
        assert!(
            classify_submitted_credentials(
                &vault,
                &login_url,
                &creds_rotated,
                None,
                true,
                false,
                now
            )
            .is_none()
        );

        // Blocklisted origin (`never_save_origins`) strictly suppresses prompts.
        assert!(
            classify_submitted_credentials(
                &vault,
                &login_url,
                &creds_rotated,
                None,
                false,
                true,
                now
            )
            .is_none()
        );

        // New username on same origin -> Save prompt.
        let creds_new = PendingSubmittedCreds {
            username: "bob@example.com".to_string(),
            password: "bob-password".to_string(),
            origin: "https://app.example.com".to_string(),
            step: "login".to_string(),
        };
        let save_prompt = classify_submitted_credentials(
            &vault,
            &login_url,
            &creds_new,
            None,
            false,
            false,
            now,
        )
        .expect("should offer Save prompt");
        assert_eq!(save_prompt.mode, SavePromptMode::Save);
        assert_eq!(save_prompt.username, "bob@example.com");

        // 2-step flow: Step 1 staged username on sibling subdomain (`accounts.example.com`)
        // combines with Step 2 password-only submission on `auth.example.com`.
        let step1_url = Url::parse("https://accounts.example.com/email").unwrap();
        let step2_url = Url::parse("https://auth.example.com/password").unwrap();
        let staged = StagedUsername::new(&step1_url, "two.step@example.com".to_string(), None, now);
        let step2_creds = PendingSubmittedCreds {
            username: String::new(),
            password: "step2-password".to_string(),
            origin: "https://auth.example.com".to_string(),
            step: "password-step".to_string(),
        };
        let two_step_prompt = classify_submitted_credentials(
            &vault,
            &step2_url,
            &step2_creds,
            Some(&staged),
            false,
            false,
            now + Duration::from_secs(60),
        )
        .expect("should pair staged Step-1 username with Step-2 password");
        assert_eq!(two_step_prompt.username, "two.step@example.com");
        assert_eq!(two_step_prompt.mode, SavePromptMode::Save);

        // Expired staged username (> 5 min TTL) must NOT be attached!
        let expired_prompt = classify_submitted_credentials(
            &vault,
            &step2_url,
            &step2_creds,
            Some(&staged),
            false,
            false,
            now + STAGED_USERNAME_TTL + Duration::from_secs(1),
        )
        .expect("password-only save still works without expired username");
        assert!(expired_prompt.username.is_empty());

        // Username-only Step 1 (empty password) must NOT trigger a Save prompt.
        let step1_creds = PendingSubmittedCreds {
            username: "two.step@example.com".to_string(),
            password: String::new(),
            origin: "https://accounts.example.com".to_string(),
            step: "username-step".to_string(),
        };
        assert!(
            classify_submitted_credentials(
                &vault,
                &step1_url,
                &step1_creds,
                None,
                false,
                false,
                now
            )
            .is_none()
        );
    }

    #[test]
    fn staged_username_ttl_incognito_guard_and_zeroize_behavior() {
        let now = Instant::now();
        let url_a = Url::parse("https://login.example.com/step1").unwrap();
        let url_b = Url::parse("https://auth.example.com/step2").unwrap();
        let url_other = Url::parse("https://attacker.org/step2").unwrap();

        let mut tab = TabAutofillState::new();
        // Incognito must never stage usernames.
        tab.stage_username(&url_a, "secret-user".to_string(), None, true, now);
        assert!(tab.staged_username.is_none());

        // Normal mode stages username and matches sibling subdomain within TTL, never foreign domain.
        tab.stage_username(
            &url_a,
            "alice@example.com".to_string(),
            Some("entry-1".to_string()),
            false,
            now,
        );
        assert!(tab.active_staged_username(&url_b, now + Duration::from_secs(10)).is_some());
        assert!(!tab.staged_username.as_ref().unwrap().matches_url(&url_other, now));

        // Navigating to a different eTLD+1 clears staged username automatically.
        tab.on_navigation(url_other.as_str(), now + Duration::from_secs(15));
        assert!(tab.staged_username.is_none());

        // Re-stage and verify automatic expiration after STAGED_USERNAME_TTL.
        tab.stage_username(&url_a, "alice@example.com".to_string(), None, false, now);
        assert!(
            tab.active_staged_username(&url_a, now + STAGED_USERNAME_TTL + Duration::from_secs(5))
                .is_none()
        );
        assert!(tab.staged_username.is_none());

        // Verify explicit Drop/zeroize path leaves no panic and clears sensitive state.
        let mut creds = PendingSubmittedCreds {
            username: "u".to_string(),
            password: "p".to_string(),
            origin: "https://example.com".to_string(),
            step: "login".to_string(),
        };
        creds.username.zeroize();
        creds.password.zeroize();
        assert!(creds.username.is_empty());
        assert!(creds.password.is_empty());
        drop(creds);

        // Insecure HTTP classification
        assert!(is_insecure_non_loopback_http(
            &Url::parse("http://example.com/login").unwrap()
        ));
        assert!(!is_insecure_non_loopback_http(
            &Url::parse("https://example.com/login").unwrap()
        ));
        assert!(!is_insecure_non_loopback_http(
            &Url::parse("http://localhost:3000/login").unwrap()
        ));
        assert!(!is_insecure_non_loopback_http(
            &Url::parse("http://127.0.0.1:8080/login").unwrap()
        ));
    }

    #[test]
    fn script_builders_embed_expected_guards_and_modes() {
        let observer = autofill_observer_user_script();
        assert!(observer.script().contains("window.top !== window.self"));
        assert!(observer.script().contains("__astralisAutofill"));
        assert!(observer.script().contains("shadowRoot"));
        assert!(observer.script().contains("composedPath"));
        assert!(!observer.script().contains("MutationObserver"));
        assert!(observer.script().contains("hasLoginCandidate"));

        let probe_no_drain = build_autofill_probe_script(false);
        assert!(probe_no_drain.contains("const __drain = false;"));
        let probe_drain = build_autofill_probe_script(true);
        assert!(probe_drain.contains("const __drain = true;"));

        let fill = build_autofill_script("alice</script>", "p&w\"1", AutofillFillMode::Auto);
        assert!(fill.contains("const __mode = \"auto\";"));
        assert!(fill.contains("HTMLInputElement"));
        assert!(fill.contains("_valueTracker"));
        assert!(fill.contains("composed: true"));
        assert!(!fill.contains("</script>"));
    }
}
