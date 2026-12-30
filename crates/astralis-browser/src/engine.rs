//! Servo engine wrapper, tab lifecycle, security enforcement, extension injection,
//! encrypted cookie synchronization, and embedder control tracking for Astralis.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::rc::Rc;
use std::sync::Arc;

use anyhow::{Context, Result};
use astralis_extensions::{
    ExtensionHostDelegate, NetworkRuleOutcome, RequestContext, ResourceType, TabCreateProperties,
    TabInfo, TabQuery, TabUpdateProperties,
};
use astralis_security::{
    BlockDecision, NavigationDecision, PermissionDecision, PermissionKind, SecurityBadge,
    SubresourceDecision, TlsConnectionInfo, UrlThreatKind, parse_x509_chain,
};
use astralis_storage::{SameSitePolicy, StoredCookie};
use cookie::{Cookie, Expiration, SameSite};
use crossbeam_channel::Sender;
use euclid::{Point2D, Scale, Size2D};
use http::StatusCode;
use http::header::{self, HeaderMap, HeaderValue};
use log::{debug, info, warn};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use servo::profile_traits::mem::MemoryReportResult;
use servo::user_contents::{UserScript, UserStyleSheet};
use servo::{
    ClipboardDelegate, ContextMenu, ContextMenuAction, CookieSource, Cursor,
    DeviceIndependentPixel, DeviceIntPoint, DeviceIntRect, DevicePixel, DownloadEvent, DownloadId,
    EmbedderControl, EmbedderControlId, EventLoopWaker, GenericSender, InputEventId,
    InputEventResult, InputMethodControl, InputMethodType, JSValue, LoadStatus, NavigationRequest,
    PermissionFeature, PermissionRequest, Preferences, RenderingContext, ScreenGeometry,
    ScreenshotCaptureError, Servo, ServoBuilder, ServoDelegate, ServoError, SimpleDialog,
    StorageType, StringRequest, Theme as ServoTheme, TlsSecurityInfo, TlsSecurityState,
    UserContentManager, WebDriverJSResult, WebDriverLoadStatusMessage, WebDriverUserPrompt,
    WebDriverUserPromptAction, WebResourceLoad, WebResourceResponse, WebView, WebViewBuilder,
    WebViewDelegate, WebViewId,
};
use servo_base::generic_channel::GenericCallback;
use tempfile::TempDir;
use time::OffsetDateTime;
use url::Url;

use crate::cli::CliArgs;
use crate::profile::BrowserProfile;
use crate::protocols::{ReaderDocument, RpcContext, build_protocol_registry, webauthn_bridge_script};
use crate::ui::autofill::{
    AutofillEngineEvent, autofill_observer_user_script, is_autofill_relevant_input_method,
};
use crate::ui::devtools::devtools_capture_user_script;

/// Maximum number of recently closed tabs remembered for `Ctrl/Cmd+Shift+T`.
pub const MAX_CLOSED_TABS: usize = 32;
/// Maximum number of engine-observed network requests kept per tab for DevTools.
const MAX_ENGINE_NETWORK_RECORDS: usize = 500;

/// A recently closed non-private tab stored for Reopen Closed Tab (`Ctrl/Cmd+Shift+T`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedTabEntry {
    pub url: Url,
    pub title: String,
}

/// Bounded LIFO stack of recently closed tabs.
#[derive(Debug, Clone)]
pub struct ClosedTabStack {
    entries: Vec<ClosedTabEntry>,
    max_entries: usize,
}

impl Default for ClosedTabStack {
    fn default() -> Self {
        Self::with_capacity(MAX_CLOSED_TABS)
    }
}

impl ClosedTabStack {
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.max(1),
        }
    }

    pub fn push(&mut self, url: Url, title: String) {
        if url.as_str() == "about:blank" {
            return;
        }
        self.entries.push(ClosedTabEntry { url, title });
        if self.entries.len() > self.max_entries {
            let drain = self.entries.len() - self.max_entries;
            self.entries.drain(0..drain);
        }
    }

    pub fn pop(&mut self) -> Option<ClosedTabEntry> {
        self.entries.pop()
    }

    pub fn peek(&self) -> Option<&ClosedTabEntry> {
        self.entries.last()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Network request or navigation event observed directly by [`BrowserEngine`] delegates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineNetworkRecord {
    pub method: String,
    pub url: String,
    pub resource_type: String,
    pub status: String,
    pub timestamp_ms: i64,
    pub blocked: bool,
}

/// Clipboard operation queued by [`AstralisClipboardDelegate`] for execution on the native
/// window-bound clipboard (`egui_winit`, backed by `smithay-clipboard` on Wayland and
/// `arboard` on X11/macOS/Windows).
pub enum PendingClipboardOp {
    Clear,
    SetText(String),
    GetText(StringRequest),
}

/// Snapshot of the currently active Servo [`InputMethodControl`], used to position both the
/// native OS IME candidate window (`app.rs`) and the focused-input autofill popup (`chrome.rs`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ActiveInputMethodSnapshot {
    pub webview_id: WebViewId,
    pub tab_id: u64,
    pub control_id: EmbedderControlId,
    pub input_method_type: InputMethodType,
    pub position: DeviceIntRect,
    pub multiline: bool,
}

/// Per-tab UI and security metadata synchronized from Servo callbacks.
#[derive(Debug, Clone)]
pub struct TabMetadata {
    pub id: WebViewId,
    pub url: Option<Url>,
    pub title: String,
    pub status_text: Option<String>,
    pub load_status: LoadStatus,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub security_badge: SecurityBadge,
    pub tls_info: Option<TlsConnectionInfo>,
    pub had_mixed_content: bool,
    pub is_private: bool,
    pub page_zoom: f32,
    pub blocked_count: u64,
    pub cursor: Cursor,
    pub is_fullscreen: bool,
    pub crashed: Option<String>,
}

impl TabMetadata {
    fn new(id: WebViewId, initial_url: Url, is_private: bool, badge: SecurityBadge) -> Self {
        Self {
            id,
            url: Some(initial_url),
            title: if is_private {
                "Private Tab".to_string()
            } else {
                "New Tab".to_string()
            },
            status_text: None,
            load_status: LoadStatus::Started,
            can_go_back: false,
            can_go_forward: false,
            security_badge: badge,
            tls_info: None,
            had_mixed_content: false,
            is_private,
            page_zoom: 1.0,
            blocked_count: 0,
            cursor: Cursor::default(),
            is_fullscreen: false,
            crashed: None,
        }
    }
}

/// Pending permission request waiting for GUI user response.
pub struct PendingPermissionPrompt {
    pub webview_id: WebViewId,
    pub origin: String,
    pub kind: PermissionKind,
    pub is_private: bool,
    pub request: Option<PermissionRequest>,
}

/// Thread-safe snapshot of tabs exposed to [`ExtensionHostDelegate`] for `chrome.tabs.*`.
#[derive(Default)]
pub(crate) struct SharedTabSnapshot {
    tabs: Mutex<Vec<TabInfo>>,
    id_map: Mutex<HashMap<u64, WebViewId>>,
    next_numeric_id: Mutex<u64>,
    pending_tab_actions: Mutex<Vec<ExtensionTabAction>>,
}

enum ExtensionTabAction {
    Create(Url, bool),
    Update(WebViewId, Url),
    Remove(Vec<WebViewId>),
}

impl SharedTabSnapshot {
    fn sync_from_engine(&self, tabs: &[WebView], meta: &HashMap<WebViewId, TabMetadata>, active: Option<WebViewId>) {
        let mut id_map = self.id_map.lock();
        let mut next_id = self.next_numeric_id.lock();
        let mut reverse: HashMap<WebViewId, u64> =
            id_map.iter().map(|(&num, &wv)| (wv, num)).collect();
        let mut out = Vec::with_capacity(tabs.len());

        for (index, wv) in tabs.iter().enumerate() {
            let wv_id = wv.id();
            let numeric_id = *reverse.entry(wv_id).or_insert_with(|| {
                *next_id += 1;
                let assigned = *next_id;
                id_map.insert(assigned, wv_id);
                assigned
            });
            let m = meta.get(&wv_id);
            out.push(TabInfo {
                id: numeric_id,
                window_id: 1,
                index,
                url: m
                    .and_then(|t| t.url.as_ref())
                    .map(|u| u.as_str().to_string())
                    .or_else(|| Some("about:blank".to_string())),
                title: m.map(|t| t.title.clone()),
                active: active == Some(wv_id),
                pinned: false,
                incognito: m.map(|t| t.is_private).unwrap_or_else(|| wv.is_private()),
                status: Some(match m.map(|t| t.load_status) {
                    Some(LoadStatus::Complete | LoadStatus::Stopped) => "complete".to_string(),
                    _ => "loading".to_string(),
                }),
            });
        }
        *self.tabs.lock() = out;
    }
}

fn tab_matches_query(tab: &TabInfo, query: &TabQuery) -> bool {
    if let Some(active) = query.active
        && tab.active != active
    {
        return false;
    }
    if let Some(pinned) = query.pinned
        && tab.pinned != pinned
    {
        return false;
    }
    if let Some(incognito) = query.incognito
        && tab.incognito != incognito
    {
        return false;
    }
    if let Some(window_id) = query.window_id
        && tab.window_id != window_id
    {
        return false;
    }
    if let Some(ref status) = query.status
        && tab.status.as_deref() != Some(status.as_str())
    {
        return false;
    }
    if let Some(ref title) = query.title
        && !tab
            .title
            .as_deref()
            .is_some_and(|t| astralis_extensions::glob_match(title, t))
    {
        return false;
    }
    if let Some(ref patterns) = query.url {
        let Some(ref tab_url_str) = tab.url else {
            return false;
        };
        let Ok(tab_url) = Url::parse(tab_url_str) else {
            return false;
        };
        let matched = patterns.iter().any(|p| {
            astralis_extensions::MatchPattern::parse(p)
                .map(|mp| mp.matches(&tab_url))
                .unwrap_or(false)
        });
        if !matched {
            return false;
        }
    }
    true
}

struct AstralisExtensionHostDelegate {
    snapshot: Arc<SharedTabSnapshot>,
}

impl ExtensionHostDelegate for AstralisExtensionHostDelegate {
    fn query_tabs(&self, query: &TabQuery) -> astralis_extensions::Result<Vec<TabInfo>> {
        let tabs = self.snapshot.tabs.lock();
        Ok(tabs
            .iter()
            .filter(|t| tab_matches_query(t, query))
            .cloned()
            .collect())
    }

    fn get_tab(&self, tab_id: u64) -> astralis_extensions::Result<Option<TabInfo>> {
        let tabs = self.snapshot.tabs.lock();
        Ok(tabs.iter().find(|t| t.id == tab_id).cloned())
    }

    fn create_tab(&self, props: TabCreateProperties) -> astralis_extensions::Result<TabInfo> {
        let url_str = props
            .url
            .unwrap_or_else(|| "astralis://newtab".to_string());
        let url = Url::parse(&url_str)
            .unwrap_or_else(|_| Url::parse("astralis://newtab").expect("valid URL"));
        self.snapshot
            .pending_tab_actions
            .lock()
            .push(ExtensionTabAction::Create(url.clone(), false));
        let mut next = self.snapshot.next_numeric_id.lock();
        *next += 1;
        Ok(TabInfo {
            id: *next,
            window_id: 1,
            index: self.snapshot.tabs.lock().len(),
            url: Some(url.to_string()),
            title: Some("New Tab".to_string()),
            active: props.active.unwrap_or(true),
            pinned: false,
            incognito: false,
            status: Some("loading".to_string()),
        })
    }

    fn update_tab(
        &self,
        tab_id: Option<u64>,
        props: TabUpdateProperties,
    ) -> astralis_extensions::Result<TabInfo> {
        let existing = {
            let tabs = self.snapshot.tabs.lock();
            match tab_id {
                Some(id) => tabs.iter().find(|t| t.id == id).cloned(),
                None => tabs.iter().find(|t| t.active).cloned(),
            }
        };
        let Some(mut info) = existing else {
            return Err(astralis_extensions::ExtensionError::ApiError(
                "target tab not found".into(),
            ));
        };
        if let Some(url_str) = props.url
            && let Ok(url) = Url::parse(&url_str)
            && let Some(&wv_id) = self.snapshot.id_map.lock().get(&info.id)
        {
            info.url = Some(url.to_string());
            self.snapshot
                .pending_tab_actions
                .lock()
                .push(ExtensionTabAction::Update(wv_id, url));
        }
        Ok(info)
    }

    fn remove_tabs(&self, tab_ids: &[u64]) -> astralis_extensions::Result<()> {
        let map = self.snapshot.id_map.lock();
        let wv_ids: Vec<WebViewId> = tab_ids
            .iter()
            .filter_map(|id| map.get(id).copied())
            .collect();
        if !wv_ids.is_empty() {
            self.snapshot
                .pending_tab_actions
                .lock()
                .push(ExtensionTabAction::Remove(wv_ids));
        }
        Ok(())
    }
}

/// Shared interior state accessible from both [`BrowserEngine`] and [`AstralisWebViewDelegate`]
/// without creating a reference cycle back to [`Servo`].
pub(crate) struct EngineShared {
    pub profile: Arc<BrowserProfile>,
    pub rpc_ctx: Arc<RpcContext>,
    pub tab_snapshot: Arc<SharedTabSnapshot>,
    pub is_headless: bool,
    pub tabs: RefCell<Vec<WebView>>,
    pub active_tab_id: Cell<Option<WebViewId>>,
    pub tab_meta: RefCell<HashMap<WebViewId, TabMetadata>>,
    pub tab_numeric_ids: RefCell<HashMap<WebViewId, u64>>,
    pub next_tab_numeric_id: Cell<u64>,
    pub embedder_controls: RefCell<HashMap<WebViewId, Vec<EmbedderControl>>>,
    /// Dedicated slot for an active right-click [`ContextMenu`] so it never shadows
    /// `SimpleDialog`/`FilePicker` `.last()` lookups in `embedder_controls`.
    pub active_context_menu: RefCell<Option<(WebViewId, ContextMenu)>>,
    /// Dedicated slot for an active [`InputMethodControl`] so text-field focus never shadows
    /// `SimpleDialog` lookups and powers both native OS IME positioning and autofill anchoring.
    pub active_input_method: RefCell<Option<(WebViewId, InputMethodControl)>>,
    /// Queued Servo file download lifecycle events drained by `BrowserChrome`.
    pub pending_downloads: RefCell<Vec<(WebViewId, DownloadId, DownloadEvent)>>,
    /// Queued Servo clipboard operations drained by `app.rs` onto `egui_winit`'s native clipboard.
    pub pending_clipboard_ops: RefCell<VecDeque<PendingClipboardOp>>,
    /// Event-driven autofill lifecycle signals drained by `BrowserChrome`.
    pub autofill_events: RefCell<Vec<AutofillEngineEvent>>,
    /// Per-(host, port) TLS handshake & X.509 chain cache populated by Servo callbacks
    /// or fallback TLS inspection for HTTP-cached / back-forward hits.
    pub tls_cache: RefCell<HashMap<(String, u16), TlsConnectionInfo>>,
    pub pending_permissions: RefCell<Vec<PendingPermissionPrompt>>,
    pub webdriver_load_senders: RefCell<HashMap<WebViewId, GenericSender<WebDriverLoadStatusMessage>>>,
    pub pending_webdriver_events: RefCell<HashMap<InputEventId, (WebViewId, Sender<()>)>>,
    pub script_interrupt_sender: RefCell<Option<GenericSender<WebDriverJSResult>>>,
    pub screen_geometry: Cell<ScreenGeometry>,
    pub hidpi_scale: Cell<Scale<f32, DeviceIndependentPixel, DevicePixel>>,
    pub default_rendering_context: Rc<dyn RenderingContext>,
    pub needs_repaint: Cell<bool>,
    pub needs_ui_update: Cell<bool>,
    /// Separate cursor-dirty flag so hover cursor updates call `window.set_cursor()` without
    /// setting `egui_dirty = true` or defeating `can_use_cached_chrome`.
    pub needs_cursor_update: Cell<bool>,
    pub exit_requested: Cell<bool>,
    /// URLs explicitly requested by the embedder/CLI/WebDriver (so `data:text/html` works
    /// for CLI `--dump-dom` and WebDriver while untrusted page redirects are still guarded).
    pub trusted_navigation_urls: RefCell<HashSet<String>>,
    /// URLs currently being upgraded from HTTP -> HTTPS (prevents redirect loops).
    pub upgraded_hosts_in_flight: RefCell<HashSet<String>>,
    /// Queued actions issued from inside `WebViewDelegate` callbacks to run cleanly after spin.
    pub deferred_navigations: RefCell<Vec<(WebViewId, Url)>>,
    pub deferred_closes: RefCell<Vec<WebViewId>>,
    pub last_memory_report: Arc<Mutex<Option<String>>>,
    pub closed_tabs: RefCell<ClosedTabStack>,
    pub network_log: RefCell<HashMap<WebViewId, VecDeque<EngineNetworkRecord>>>,
}

impl EngineShared {
    pub fn numeric_tab_id(&self, wv_id: WebViewId) -> u64 {
        let mut map = self.tab_numeric_ids.borrow_mut();
        if let Some(&id) = map.get(&wv_id) {
            return id;
        }
        let next = self.next_tab_numeric_id.get().saturating_add(1);
        self.next_tab_numeric_id.set(next);
        map.insert(wv_id, next);
        next
    }

    fn sync_tab_snapshot(&self) {
        let tabs = self.tabs.borrow();
        let meta = self.tab_meta.borrow();
        self.tab_snapshot
            .sync_from_engine(&tabs, &meta, self.active_tab_id.get());
    }

    fn record_network_event(
        &self,
        tab_id: WebViewId,
        method: &str,
        url: &Url,
        resource_type: &str,
        status: &str,
        blocked: bool,
    ) {
        if url.scheme() == "astralis-rpc" {
            return;
        }
        let mut map = self.network_log.borrow_mut();
        let queue = map.entry(tab_id).or_default();
        queue.push_back(EngineNetworkRecord {
            method: method.to_string(),
            url: url.as_str().to_string(),
            resource_type: resource_type.to_string(),
            status: status.to_string(),
            timestamp_ms: OffsetDateTime::now_utc().unix_timestamp() * 1000,
            blocked,
        });
        while queue.len() > MAX_ENGINE_NETWORK_RECORDS {
            queue.pop_front();
        }
    }
}

/// Servo [`ClipboardDelegate`] routing WebView clipboard operations to `egui_winit`'s native
/// window-bound clipboard in headed desktop mode.
struct AstralisClipboardDelegate {
    shared: Rc<EngineShared>,
}

impl ClipboardDelegate for AstralisClipboardDelegate {
    fn clear(&self, _webview: WebView) {
        if !self.shared.is_headless {
            self.shared
                .pending_clipboard_ops
                .borrow_mut()
                .push_back(PendingClipboardOp::Clear);
            self.shared.needs_ui_update.set(true);
        }
    }

    fn get_text(&self, _webview: WebView, request: StringRequest) {
        if !self.shared.is_headless {
            self.shared
                .pending_clipboard_ops
                .borrow_mut()
                .push_back(PendingClipboardOp::GetText(request));
            self.shared.needs_ui_update.set(true);
        }
    }

    fn set_text(&self, _webview: WebView, new_contents: String) {
        if !self.shared.is_headless {
            self.shared
                .pending_clipboard_ops
                .borrow_mut()
                .push_back(PendingClipboardOp::SetText(new_contents));
            self.shared.needs_ui_update.set(true);
        }
    }
}

struct AstralisServoDelegate {
    profile: Arc<BrowserProfile>,
}

impl ServoDelegate for AstralisServoDelegate {
    fn notify_devtools_server_started(&self, port: u16, token: String) {
        info!("Servo remote DevTools server listening on 127.0.0.1:{port} (token: {token})");
    }

    fn notify_error(&self, error: ServoError) {
        warn!("Servo engine error: {error:?}");
    }

    fn load_web_resource(&self, load: WebResourceLoad) {
        let req = load.request();
        let url = req.url.as_url().clone();
        let resource_type = destination_to_resource_type(&req.destination, req.is_for_main_frame);
        if matches!(
            self.profile.content_blocker.should_block(&url, None),
            BlockDecision::Block { .. }
        ) {
            block_web_resource_load(load, url, resource_type);
        }
    }
}

/// [`WebViewDelegate`] implementation connecting Servo events to Astralis security,
/// extensions, tab metadata, GUI dialogs, and WebDriver automation.
pub struct AstralisWebViewDelegate {
    shared: Rc<EngineShared>,
    clipboard_delegate: Rc<AstralisClipboardDelegate>,
}

impl WebViewDelegate for AstralisWebViewDelegate {
    fn screen_geometry(&self, _webview: WebView) -> Option<ScreenGeometry> {
        Some(self.shared.screen_geometry.get())
    }

    fn notify_url_changed(&self, webview: WebView, url: Url) {
        let id = webview.id();
        let is_private = webview.is_private();
        let cached_tls = tls_cache_key(&url)
            .and_then(|key| self.shared.tls_cache.borrow().get(&key).cloned());
        let mut meta_map = self.shared.tab_meta.borrow_mut();
        if let Some(meta) = meta_map.get_mut(&id) {
            let same_document = meta.url.as_ref().is_some_and(|prev| {
                prev.scheme() == url.scheme()
                    && prev.host_str() == url.host_str()
                    && prev.port() == url.port()
                    && prev.path() == url.path()
                    && prev.query() == url.query()
            });
            meta.had_mixed_content = false;
            meta.security_badge = self
                .shared
                .profile
                .url_guard
                .classify_security_state(&url, false);
            meta.tls_info = cached_tls;
            meta.url = Some(url.clone());
            if !same_document
                || meta.title.is_empty()
                || meta.title == "New Tab"
                || meta.title == "Private Tab"
            {
                meta.title = fallback_title_for_url(&url, is_private);
            }
            self.shared
                .profile
                .record_history(&url, &meta.title, is_private);
        }
        drop(meta_map);
        let tab_id = self.shared.numeric_tab_id(id);
        self.shared
            .autofill_events
            .borrow_mut()
            .push(AutofillEngineEvent::UrlChanged {
                tab_id,
                url: url.as_str().to_string(),
            });
        self.shared.needs_ui_update.set(true);
        self.shared.sync_tab_snapshot();
    }

    fn notify_page_title_changed(&self, webview: WebView, title: Option<String>) {
        let id = webview.id();
        let is_private = webview.is_private();
        let mut meta_map = self.shared.tab_meta.borrow_mut();
        if let Some(meta) = meta_map.get_mut(&id)
            && let Some(t) = title.filter(|s| !s.trim().is_empty())
        {
            meta.title = t.clone();
            if let Some(ref url) = meta.url {
                self.shared
                    .profile
                    .update_latest_history_title(url, &t, is_private);
            }
        }
        drop(meta_map);
        self.shared.needs_ui_update.set(true);
        self.shared.sync_tab_snapshot();
    }

    fn notify_status_text_changed(&self, webview: WebView, status: Option<String>) {
        if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&webview.id()) {
            meta.status_text = status;
        }
        self.shared.needs_ui_update.set(true);
    }

    fn notify_load_status_changed(&self, webview: WebView, status: LoadStatus) {
        let id = webview.id();
        let current_url = {
            let mut meta_map = self.shared.tab_meta.borrow_mut();
            if let Some(meta) = meta_map.get_mut(&id) {
                meta.load_status = status;
                meta.url.as_ref().map(|u| u.as_str().to_string())
            } else {
                None
            }
        };
        if let Some(sender) = self.shared.webdriver_load_senders.borrow().get(&id) {
            let _ = sender.send(WebDriverLoadStatusMessage {
                webview_id: id,
                status,
            });
        }
        if status == LoadStatus::Complete {
            self.shared.webdriver_load_senders.borrow_mut().remove(&id);
            let url = current_url
                .or_else(|| webview.url().map(|u| u.as_str().to_string()))
                .unwrap_or_default();
            let tab_id = self.shared.numeric_tab_id(id);
            self.shared
                .autofill_events
                .borrow_mut()
                .push(AutofillEngineEvent::LoadComplete { tab_id, url });
        }
        self.shared.needs_ui_update.set(true);
        self.shared.sync_tab_snapshot();
    }

    fn notify_history_changed(&self, webview: WebView, entries: Vec<Url>, current: usize) {
        let id = webview.id();
        let cached_tls = entries
            .get(current)
            .and_then(tls_cache_key)
            .and_then(|key| self.shared.tls_cache.borrow().get(&key).cloned());
        if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&id) {
            meta.can_go_back = current > 0;
            meta.can_go_forward = current + 1 < entries.len();
            if let Some(url) = entries.get(current) {
                meta.url = Some(url.clone());
                meta.security_badge = self
                    .shared
                    .profile
                    .url_guard
                    .classify_security_state(url, meta.had_mixed_content);
                meta.tls_info = cached_tls;
            }
        }
        self.shared.needs_ui_update.set(true);
    }

    fn notify_tls_security_info(&self, webview: WebView, url: Url, info: TlsSecurityInfo) {
        let Some(key) = tls_cache_key(&url) else {
            return;
        };
        let converted = convert_servo_tls_info(&info);
        self.shared
            .tls_cache
            .borrow_mut()
            .insert(key.clone(), converted.clone());
        if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&webview.id()) {
            let url_matches = meta
                .url
                .as_ref()
                .and_then(tls_cache_key)
                .is_none_or(|cur_key| cur_key == key);
            if url_matches {
                meta.tls_info = Some(converted);
            }
        }
        self.shared.needs_ui_update.set(true);
    }

    fn notify_download_event(&self, webview: WebView, id: DownloadId, event: DownloadEvent) {
        self.shared
            .pending_downloads
            .borrow_mut()
            .push((webview.id(), id, event));
        self.shared.needs_ui_update.set(true);
    }

    fn notify_cursor_changed(&self, webview: WebView, cursor: Cursor) {
        if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&webview.id()) {
            meta.cursor = cursor;
        }
        self.shared.needs_cursor_update.set(true);
    }

    fn notify_new_frame_ready(&self, _webview: WebView) {
        // Defer painting to the active embedder loop (`HeadlessSession::spin_once` in headless
        // mode, or `DesktopApp::redraw` in headed mode) so each WebRender frame is painted and
        // presented exactly once without double-rasterizing or triggering spurious FrameStart ticks.
        self.shared.needs_repaint.set(true);
    }

    fn notify_fullscreen_state_changed(&self, webview: WebView, is_fullscreen: bool) {
        if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&webview.id()) {
            meta.is_fullscreen = is_fullscreen;
        }
        self.shared.needs_ui_update.set(true);
    }

    fn notify_crashed(&self, webview: WebView, reason: String, _backtrace: Option<String>) {
        warn!("WebView {:?} crashed: {reason}", webview.id());
        if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&webview.id()) {
            meta.crashed = Some(reason);
        }
        self.shared.needs_ui_update.set(true);
    }

    fn notify_closed(&self, webview: WebView) {
        self.shared.deferred_closes.borrow_mut().push(webview.id());
    }

    fn notify_input_event_handled(
        &self,
        _webview: WebView,
        event_id: InputEventId,
        _result: InputEventResult,
    ) {
        if let Some((_, sender)) = self
            .shared
            .pending_webdriver_events
            .borrow_mut()
            .remove(&event_id)
        {
            let _ = sender.send(());
        }
    }

    fn request_navigation(&self, webview: WebView, navigation_request: NavigationRequest) {
        let url = navigation_request.url.clone();
        let id = webview.id();
        let is_private = webview.is_private() || self.shared.profile.is_incognito;

        let emit_nav_submitting = |this: &Self| {
            if is_private {
                return;
            }
            let current_web_url = this
                .shared
                .tab_meta
                .borrow()
                .get(&id)
                .and_then(|m| m.url.clone())
                .or_else(|| webview.url())
                .filter(|u| matches!(u.scheme(), "http" | "https"));
            if let Some(prev_url) = current_web_url {
                let tab_id = this.shared.numeric_tab_id(id);
                this.shared
                    .autofill_events
                    .borrow_mut()
                    .push(AutofillEngineEvent::NavigationSubmitting {
                        tab_id,
                        url: prev_url.as_str().to_string(),
                    });
                this.shared.needs_ui_update.set(true);
            }
        };

        // Allow internal Astralis pages unconditionally.
        if matches!(
            url.scheme(),
            "astralis" | "about" | "chrome-extension" | "moz-extension" | "astralis-extension"
        ) {
            emit_nav_submitting(self);
            self.shared
                .record_network_event(id, "GET", &url, "document", "internal", false);
            navigation_request.allow();
            return;
        }

        // 1. Check UrlSecurityGuard for dangerous schemes (javascript:, vbscript:, untrusted data:).
        let is_trusted_embedder_nav = self.shared.is_headless
            || self
                .shared
                .trusted_navigation_urls
                .borrow_mut()
                .remove(url.as_str());

        let risk = self.shared.profile.url_guard.inspect_navigation(&url);
        if !risk.is_safe() {
            let block_scheme = risk.has_threat(UrlThreatKind::DangerousScheme)
                && (url.scheme().eq_ignore_ascii_case("javascript")
                    || url.scheme().eq_ignore_ascii_case("vbscript")
                    || !is_trusted_embedder_nav);
            if block_scheme {
                let reason = risk
                    .summary()
                    .unwrap_or_else(|| "Dangerous navigation blocked".to_string());
                warn!("Blocking dangerous navigation to '{}': {reason}", url);
                self.shared.record_network_event(
                    id,
                    "GET",
                    &url,
                    "document",
                    "blocked (URL guard)",
                    true,
                );
                navigation_request.deny();
                if let Some(blocked_page) = build_blocked_url(&url, &reason) {
                    self.shared
                        .deferred_navigations
                        .borrow_mut()
                        .push((id, blocked_page));
                }
                return;
            }
        }

        // 2. Evaluate HTTPS-First / HTTPS-Only policy.
        match self
            .shared
            .profile
            .https_policy
            .evaluate_navigation_in_context(&url, is_private)
        {
            NavigationDecision::Allow => {
                emit_nav_submitting(self);
                self.shared
                    .record_network_event(id, "GET", &url, "document", "navigation", false);
                navigation_request.allow();
            }
            NavigationDecision::UpgradeTo(https_url) => {
                let key = https_url.as_str().to_string();
                let already_upgrading = !self
                    .shared
                    .upgraded_hosts_in_flight
                    .borrow_mut()
                    .insert(key);
                if already_upgrading {
                    emit_nav_submitting(self);
                    self.shared
                        .record_network_event(id, "GET", &url, "document", "navigation", false);
                    navigation_request.allow();
                } else {
                    info!("HTTPS-First upgrading '{}' -> '{}'", url, https_url);
                    self.shared.record_network_event(
                        id,
                        "GET",
                        &url,
                        "document",
                        "upgraded HTTPS",
                        false,
                    );
                    navigation_request.deny();
                    self.shared
                        .deferred_navigations
                        .borrow_mut()
                        .push((id, https_url));
                }
            }
            NavigationDecision::Block { url: blocked, reason }
            | NavigationDecision::WarnInsecure { url: blocked, reason } => {
                warn!("HTTPS policy blocked '{}': {reason}", blocked);
                self.shared.record_network_event(
                    id,
                    "GET",
                    &blocked,
                    "document",
                    "blocked (HTTPS policy)",
                    true,
                );
                navigation_request.deny();
                if let Some(blocked_page) = build_blocked_url(&blocked, &reason) {
                    self.shared
                        .deferred_navigations
                        .borrow_mut()
                        .push((id, blocked_page));
                }
            }
        }
    }

    fn load_web_resource(&self, webview: WebView, load: WebResourceLoad) {
        let req = load.request();
        let url = req.url.as_url().clone();
        let is_private = webview.is_private() || self.shared.profile.is_incognito;
        let tab_id = webview.id();
        let page_origin = webview.url();
        let resource_type = destination_to_resource_type(&req.destination, req.is_for_main_frame);
        let res_type_label = resource_type_label(resource_type);

        // 1. Evaluate MV3 DNR & MV2 webRequest rules across active extensions (fast-skip when empty).
        if self.shared.profile.extensions.has_active_network_rules() {
            let method_str = req.method.as_str().to_string();
            let mut ctx = RequestContext::new(url.clone(), resource_type)
                .with_method(req.method.as_str());
            if let Some(ref referrer) = req.referrer_url {
                ctx = ctx.with_initiator(referrer.as_url().clone());
            } else if let Some(ref origin) = page_origin {
                ctx = ctx.with_initiator(origin.clone());
            }

            match self
                .shared
                .profile
                .extensions
                .evaluate_network_request(&ctx, is_private)
            {
                NetworkRuleOutcome::Block => {
                    debug!("Extension DNR blocked '{}'", url);
                    if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&tab_id) {
                        meta.blocked_count += 1;
                    }
                    self.shared.record_network_event(
                        tab_id,
                        &method_str,
                        &url,
                        res_type_label,
                        "blocked (extension DNR)",
                        true,
                    );
                    block_web_resource_load(load, url, resource_type);
                    self.shared.needs_ui_update.set(true);
                    return;
                }
                NetworkRuleOutcome::Redirect(target) | NetworkRuleOutcome::UpgradeScheme(target) => {
                    debug!("Extension DNR redirecting '{}' -> '{}'", url, target);
                    self.shared.record_network_event(
                        tab_id,
                        &method_str,
                        &url,
                        res_type_label,
                        "redirected (extension)",
                        false,
                    );
                    let mut headers = HeaderMap::new();
                    if let Ok(val) = HeaderValue::from_str(target.as_str()) {
                        headers.insert(header::LOCATION, val);
                    }
                    let response = WebResourceResponse::new(url)
                        .status_code(StatusCode::TEMPORARY_REDIRECT)
                        .headers(headers);
                    load.intercept(response).finish();
                    return;
                }
                NetworkRuleOutcome::Allow | NetworkRuleOutcome::ModifyHeaders { .. } => {}
            }
        }

        // 2. Evaluate built-in ContentBlocker (trackers / ad / malware domains).
        if !req.is_for_main_frame
            && matches!(
                self.shared
                    .profile
                    .content_blocker
                    .should_block(&url, page_origin.as_ref()),
                BlockDecision::Block { .. }
            )
        {
            debug!("ContentBlocker blocked '{}'", url);
            if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&tab_id) {
                meta.blocked_count += 1;
            }
            let method_str = req.method.as_str().to_string();
            self.shared.record_network_event(
                tab_id,
                &method_str,
                &url,
                res_type_label,
                "blocked (tracker)",
                true,
            );
            block_web_resource_load(load, url, resource_type);
            self.shared.needs_ui_update.set(true);
            return;
        }

        // 3. Check mixed active content on HTTPS pages.
        if !req.is_for_main_frame
            && let Some(ref page_url) = page_origin
            && matches!(
                self.shared
                    .profile
                    .url_guard
                    .check_subresource(page_url, &url, true),
                SubresourceDecision::BlockMixedContent { .. }
            )
        {
            if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&tab_id) {
                meta.had_mixed_content = true;
                meta.security_badge = self
                    .shared
                    .profile
                    .url_guard
                    .classify_security_state(page_url, true);
            }
            self.shared.needs_ui_update.set(true);
        }
    }

    fn request_permission(&self, webview: WebView, request: PermissionRequest) {
        let is_private = webview.is_private() || self.shared.profile.is_incognito;
        let kind = servo_permission_to_kind(request.feature());
        let Some(url) = webview.url() else {
            request.deny();
            return;
        };

        let Some(kind) = kind else {
            // Features without a mapped Astralis permission policy default to deny for safety.
            request.deny();
            return;
        };

        match self
            .shared
            .profile
            .permissions
            .check_url_permission(&url, kind, is_private)
        {
            PermissionDecision::Allow => request.allow(),
            PermissionDecision::Deny => request.deny(),
            PermissionDecision::Prompt => {
                if self.shared.is_headless {
                    // Never hang headless runs waiting on an interactive permission dialog.
                    request.deny();
                } else {
                    self.shared
                        .pending_permissions
                        .borrow_mut()
                        .push(PendingPermissionPrompt {
                            webview_id: webview.id(),
                            origin: url.origin().ascii_serialization(),
                            kind,
                            is_private,
                            request: Some(request),
                        });
                    self.shared.needs_ui_update.set(true);
                }
            }
        }
    }

    fn show_embedder_control(&self, webview: WebView, embedder_control: EmbedderControl) {
        if let EmbedderControl::ContextMenu(menu) = embedder_control {
            *self.shared.active_context_menu.borrow_mut() = Some((webview.id(), menu));
            self.shared.needs_ui_update.set(true);
            return;
        }
        if let EmbedderControl::InputMethod(ime) = embedder_control {
            let wv_id = webview.id();
            let kind = ime.input_method_type();
            let rect = ime.position();
            let tab_id = self.shared.numeric_tab_id(wv_id);
            let prev = self
                .shared
                .active_input_method
                .borrow_mut()
                .replace((wv_id, ime));
            if is_autofill_relevant_input_method(kind) {
                self.shared
                    .autofill_events
                    .borrow_mut()
                    .push(AutofillEngineEvent::InputFocused {
                        tab_id,
                        kind,
                        rect_device_px: [rect.min.x, rect.min.y, rect.max.x, rect.max.y],
                    });
            } else if let Some((prev_wv, _)) = prev {
                let prev_tab_id = self.shared.numeric_tab_id(prev_wv);
                self.shared
                    .autofill_events
                    .borrow_mut()
                    .push(AutofillEngineEvent::InputBlurred {
                        tab_id: prev_tab_id,
                    });
            }
            self.shared.needs_ui_update.set(true);
            return;
        }

        let is_simple_dialog = matches!(embedder_control, EmbedderControl::SimpleDialog(_));
        self.shared
            .embedder_controls
            .borrow_mut()
            .entry(webview.id())
            .or_default()
            .push(embedder_control);

        // Per W3C WebDriver spec, opening a user prompt interrupts pending script execution.
        if is_simple_dialog
            && let Some(sender) = self.shared.script_interrupt_sender.borrow().as_ref()
        {
            let _ = sender.send(Ok(JSValue::Null));
        }

        self.shared.needs_ui_update.set(true);
    }

    fn hide_embedder_control(&self, webview: WebView, control_id: EmbedderControlId) {
        {
            let mut active_menu = self.shared.active_context_menu.borrow_mut();
            if active_menu
                .as_ref()
                .is_some_and(|(wv_id, menu)| *wv_id == webview.id() && menu.id() == control_id)
            {
                *active_menu = None;
            }
        }
        {
            let mut active_ime = self.shared.active_input_method.borrow_mut();
            if active_ime
                .as_ref()
                .is_some_and(|(wv_id, ime)| *wv_id == webview.id() && ime.id() == control_id)
            {
                *active_ime = None;
                let tab_id = self.shared.numeric_tab_id(webview.id());
                self.shared
                    .autofill_events
                    .borrow_mut()
                    .push(AutofillEngineEvent::InputBlurred { tab_id });
            }
        }
        let mut map = self.shared.embedder_controls.borrow_mut();
        if let Some(controls) = map.get_mut(&webview.id()) {
            controls.retain(|c| c.id() != control_id);
        }
        map.retain(|_, v| !v.is_empty());
        self.shared.needs_ui_update.set(true);
    }

    fn request_create_new(&self, parent_webview: WebView, request: servo::CreateNewWebViewRequest) {
        let is_private = parent_webview.is_private() || self.shared.profile.is_incognito;
        let mut builder = request
            .builder(self.shared.default_rendering_context.clone())
            .private(is_private)
            .hidpi_scale_factor(self.shared.hidpi_scale.get())
            .delegate(parent_webview.delegate());
        if !self.shared.is_headless {
            builder = builder.clipboard_delegate(self.clipboard_delegate.clone());
        }
        let webview = builder.build();
        let id = webview.id();
        let _ = self.shared.numeric_tab_id(id);
        if is_private {
            self.shared.rpc_ctx.register_private_webview(id);
        }
        let blank = Url::parse("about:blank").expect("valid URL");
        let badge = self
            .shared
            .profile
            .url_guard
            .classify_security_state(&blank, false);
        self.shared
            .tab_meta
            .borrow_mut()
            .insert(id, TabMetadata::new(id, blank, is_private, badge));
        self.shared.tabs.borrow_mut().push(webview);
        self.shared.active_tab_id.set(Some(id));
        self.shared.sync_tab_snapshot();
        self.shared.needs_ui_update.set(true);
    }
}

/// Core Servo-powered browser engine shared by both headed desktop GUI and headless/WebDriver modes.
pub struct BrowserEngine {
    pub servo: Servo,
    pub profile: Arc<BrowserProfile>,
    pub default_preferences: Preferences,
    user_content_normal: Rc<UserContentManager>,
    user_content_private: Rc<UserContentManager>,
    injected_scripts_normal: RefCell<Vec<Rc<UserScript>>>,
    injected_styles_normal: RefCell<Vec<Rc<UserStyleSheet>>>,
    injected_scripts_private: RefCell<Vec<Rc<UserScript>>>,
    injected_styles_private: RefCell<Vec<Rc<UserStyleSheet>>>,
    devtools_capture_script: RefCell<Option<Rc<UserScript>>>,
    custom_stylesheets: Vec<Rc<UserStyleSheet>>,
    delegate: Rc<AstralisWebViewDelegate>,
    clipboard_delegate: Rc<AstralisClipboardDelegate>,
    pub(crate) shared: Rc<EngineShared>,
    /// Ephemeral directories handed to Servo so Servo itself never persists plaintext caches/cookies.
    _servo_ephemeral_storage: TempDir,
    _servo_ephemeral_cache: TempDir,
}

impl BrowserEngine {
    /// Boots a new Servo instance wired to `profile`, custom protocols, extensions, and security guards.
    pub fn new(
        cli: &CliArgs,
        profile: Arc<BrowserProfile>,
        event_loop_waker: Box<dyn EventLoopWaker>,
        default_rendering_context: Rc<dyn RenderingContext>,
        is_headless: bool,
    ) -> Result<Rc<Self>> {
        crate::init_crypto();

        let servo_ephemeral_storage =
            TempDir::new().context("failed to create ephemeral Servo storage dir")?;
        let servo_ephemeral_cache =
            TempDir::new().context("failed to create ephemeral Servo cache dir")?;

        let opts = cli.build_servo_opts(
            servo_ephemeral_storage.path(),
            servo_ephemeral_cache.path(),
        );
        let mut preferences = cli.build_servo_preferences()?;
        let explicit_scrollbar_pref = cli.pref.iter().any(|raw| {
            let key = raw.split_once('=').map_or(raw.as_str(), |(k, _)| k).trim();
            key == "shell_scrollbars_enabled" || key == "shell.scrollbars.enabled"
        });
        if !explicit_scrollbar_pref {
            preferences.shell_scrollbars_enabled = !is_headless;
        }
        let explicit_scrollbar_css_pref = cli.pref.iter().any(|raw| {
            let key = raw.split_once('=').map_or(raw.as_str(), |(k, _)| k).trim();
            key == "layout_css_scrollbar_styling_enabled"
                || key == "layout.css.scrollbar-styling.enabled"
        });
        if !explicit_scrollbar_css_pref {
            preferences.layout_css_scrollbar_styling_enabled = true;
        }
        let explicit_glvideo_pref = cli.pref.iter().any(|raw| {
            let key = raw
                .split_once('=')
                .map_or(raw.as_str(), |(k, _)| k)
                .trim()
                .replace(['.', '-'], "_");
            key == "media_glvideo_enabled"
        });
        if !explicit_glvideo_pref {
            preferences.media_glvideo_enabled = !is_headless && !opts.multiprocess;
        }
        // GL-accelerated video requires a headed single-process OpenGL context;
        // raw EGLDisplay/EGLContext pointers must never cross multiprocess boundaries (Servo #24211).
        if is_headless || opts.multiprocess {
            preferences.media_glvideo_enabled = false;
        }

        let rpc_ctx = Arc::new(RpcContext::new());
        let protocol_registry = build_protocol_registry(Arc::clone(&profile), Arc::clone(&rpc_ctx));

        let servo = ServoBuilder::default()
            .opts(opts)
            .preferences(preferences.clone())
            .protocol_registry(protocol_registry)
            .event_loop_waker(event_loop_waker)
            .build();

        servo.set_delegate(Rc::new(AstralisServoDelegate {
            profile: Arc::clone(&profile),
        }));

        let tab_snapshot = Arc::new(SharedTabSnapshot::default());
        profile
            .extensions
            .set_host_delegate(Arc::new(AstralisExtensionHostDelegate {
                snapshot: Arc::clone(&tab_snapshot),
            }));

        let user_content_normal = Rc::new(UserContentManager::new(&servo));
        let user_content_private = Rc::new(UserContentManager::new(&servo));

        let bridge_script = Rc::new(webauthn_bridge_script());
        user_content_normal.add_script(bridge_script.clone());
        user_content_private.add_script(bridge_script);

        let autofill_observer = Rc::new(autofill_observer_user_script());
        user_content_normal.add_script(autofill_observer.clone());
        user_content_private.add_script(autofill_observer);

        // Gate the DevTools console/fetch/XHR capture shim so normal browsing and benchmarks
        // incur zero JS monkey-patching or startup rAF overhead when DevTools is closed.
        // Opening built-in DevTools injects the shim on demand for the current page and calls
        // `set_devtools_capture_enabled(true)` for subsequent navigations/reloads.
        let devtools_capture_script = if !is_headless && cli.devtools.is_some() {
            let devtools_shim = Rc::new(devtools_capture_user_script());
            user_content_normal.add_script(devtools_shim.clone());
            user_content_private.add_script(devtools_shim.clone());
            Some(devtools_shim)
        } else {
            None
        };

        let mut custom_stylesheets = Vec::new();
        for css_path in &cli.user_stylesheet {
            let source = fs::read_to_string(css_path).with_context(|| {
                format!("failed to read user stylesheet '{}'", css_path.display())
            })?;
            let url = Url::from_file_path(
                fs::canonicalize(css_path).unwrap_or_else(|_| css_path.clone()),
            )
            .unwrap_or_else(|_| Url::parse("about:blank").expect("valid URL"));
            let sheet = Rc::new(UserStyleSheet::new(source, url));
            user_content_normal.add_stylesheet(sheet.clone());
            user_content_private.add_stylesheet(sheet.clone());
            custom_stylesheets.push(sheet);
        }

        let initial_size = default_rendering_context.size2d().to_i32();
        let initial_geometry = ScreenGeometry {
            size: initial_size,
            available_size: initial_size,
            window_rect: DeviceIntRect::from_origin_and_size(Point2D::zero(), initial_size),
        };

        let shared = Rc::new(EngineShared {
            profile: Arc::clone(&profile),
            rpc_ctx,
            tab_snapshot,
            is_headless,
            tabs: RefCell::new(Vec::new()),
            active_tab_id: Cell::new(None),
            tab_meta: RefCell::new(HashMap::new()),
            tab_numeric_ids: RefCell::new(HashMap::new()),
            next_tab_numeric_id: Cell::new(0),
            embedder_controls: RefCell::new(HashMap::new()),
            active_context_menu: RefCell::new(None),
            active_input_method: RefCell::new(None),
            pending_downloads: RefCell::new(Vec::new()),
            pending_clipboard_ops: RefCell::new(VecDeque::new()),
            autofill_events: RefCell::new(Vec::new()),
            tls_cache: RefCell::new(HashMap::new()),
            pending_permissions: RefCell::new(Vec::new()),
            webdriver_load_senders: RefCell::new(HashMap::new()),
            pending_webdriver_events: RefCell::new(HashMap::new()),
            script_interrupt_sender: RefCell::new(None),
            screen_geometry: Cell::new(initial_geometry),
            hidpi_scale: Cell::new(Scale::new(1.0)),
            default_rendering_context,
            needs_repaint: Cell::new(false),
            needs_ui_update: Cell::new(true),
            needs_cursor_update: Cell::new(false),
            exit_requested: Cell::new(false),
            trusted_navigation_urls: RefCell::new(HashSet::new()),
            upgraded_hosts_in_flight: RefCell::new(HashSet::new()),
            deferred_navigations: RefCell::new(Vec::new()),
            deferred_closes: RefCell::new(Vec::new()),
            last_memory_report: Arc::new(Mutex::new(None)),
            closed_tabs: RefCell::new(ClosedTabStack::default()),
            network_log: RefCell::new(HashMap::new()),
        });

        let clipboard_delegate = Rc::new(AstralisClipboardDelegate {
            shared: Rc::clone(&shared),
        });
        let delegate = Rc::new(AstralisWebViewDelegate {
            shared: Rc::clone(&shared),
            clipboard_delegate: Rc::clone(&clipboard_delegate),
        });

        let engine = Rc::new(Self {
            servo,
            profile,
            default_preferences: preferences,
            user_content_normal,
            user_content_private,
            injected_scripts_normal: RefCell::new(Vec::new()),
            injected_styles_normal: RefCell::new(Vec::new()),
            injected_scripts_private: RefCell::new(Vec::new()),
            injected_styles_private: RefCell::new(Vec::new()),
            devtools_capture_script: RefCell::new(devtools_capture_script),
            custom_stylesheets,
            delegate,
            clipboard_delegate,
            shared,
            _servo_ephemeral_storage: servo_ephemeral_storage,
            _servo_ephemeral_cache: servo_ephemeral_cache,
        });

        engine.refresh_extension_user_contents();
        engine.restore_cookies_from_encrypted_store();

        Ok(engine)
    }

    /// Enables or disables automatic injection of the DevTools console/network capture
    /// user script on new document loads.
    ///
    /// Disabled while DevTools is closed so pages and benchmarks incur zero
    /// `console.*` / `fetch` / `XMLHttpRequest` wrapper or startup `rAF` overhead.
    pub fn set_devtools_capture_enabled(&self, enabled: bool) {
        if self.shared.is_headless {
            return;
        }
        let mut slot = self.devtools_capture_script.borrow_mut();
        if enabled {
            if slot.is_none() {
                let script = Rc::new(devtools_capture_user_script());
                self.user_content_normal.add_script(script.clone());
                self.user_content_private.add_script(script.clone());
                *slot = Some(script);
            }
        } else if let Some(script) = slot.take() {
            self.user_content_normal.remove_script(script.clone());
            self.user_content_private.remove_script(script);
        }
    }

    /// Returns whether the DevTools capture user script is currently registered for new loads.
    pub fn is_devtools_capture_enabled(&self) -> bool {
        self.devtools_capture_script.borrow().is_some()
    }

    /// Records runtime GPU renderer and hardware video acceleration diagnostics so both
    /// `astralis://settings` and the System drawer report live graphics capabilities.
    pub fn set_graphics_accel_status(&self, status: crate::drm::GraphicsAccelStatus) {
        self.shared.rpc_ctx.set_graphics_accel(status);
    }

    /// Returns the recorded GPU rendering and hardware video acceleration diagnostics.
    pub fn graphics_accel_status(&self) -> crate::drm::GraphicsAccelStatus {
        self.shared.rpc_ctx.graphics_accel()
    }

    /// Rebuilds extension content scripts & stylesheets on both normal and private
    /// [`UserContentManager`]s so enabled/disabled/incognito changes take effect on reload.
    pub fn refresh_extension_user_contents(&self) {
        for old in self.injected_scripts_normal.borrow_mut().drain(..) {
            self.user_content_normal.remove_script(old);
        }
        for old in self.injected_styles_normal.borrow_mut().drain(..) {
            self.user_content_normal.remove_stylesheet(old);
        }
        for old in self.injected_scripts_private.borrow_mut().drain(..) {
            self.user_content_private.remove_script(old);
        }
        for old in self.injected_styles_private.borrow_mut().drain(..) {
            self.user_content_private.remove_stylesheet(old);
        }

        // Probe with an `<all_urls>` representative URL and guard execution per-page via JS URL check.
        // We iterate all installed extensions and wrap each content script with its match conditions
        // by generating URL-gated injections using `astralis-extensions` manifests.
        let extensions = self.profile.extensions.list_extensions();
        for summary in extensions {
            if !summary.enabled {
                continue;
            }
            let Ok(manifest) = self.profile.extensions.get_manifest(&summary.id) else {
                continue;
            };
            // Gather injections using a probe URL matching `<all_urls>` or the script's first match pattern.
            let mut probe_urls = Vec::new();
            for cs in &manifest.content_scripts {
                for pat in &cs.matches {
                    if let Some(probe) = probe_url_for_pattern(pat) {
                        probe_urls.push(probe);
                        break;
                    }
                }
            }
            if probe_urls.is_empty() {
                continue;
            }

            let mut seen_normal = HashSet::new();
            let mut seen_private = HashSet::new();

            for probe in &probe_urls {
                for inj in self.profile.extensions.injections_for_url(probe, false) {
                    if inj.extension_id != summary.id {
                        continue;
                    }
                    let key = format!("{}:{:?}:{:?}", inj.extension_id, inj.script_files, inj.css_files);
                    if !seen_normal.insert(key) {
                        continue;
                    }
                    if !inj.js.is_empty() {
                        let script = Rc::new(UserScript::new(inj.js.clone(), None));
                        self.user_content_normal.add_script(script.clone());
                        self.injected_scripts_normal.borrow_mut().push(script);
                    }
                    for (idx, css) in inj.css.iter().enumerate() {
                        let css_url = Url::parse(&format!(
                            "chrome-extension://{}/style-{idx}.css",
                            inj.extension_id
                        ))
                        .unwrap_or_else(|_| Url::parse("about:blank").expect("valid URL"));
                        let sheet = Rc::new(UserStyleSheet::new(css.clone(), css_url));
                        self.user_content_normal.add_stylesheet(sheet.clone());
                        self.injected_styles_normal.borrow_mut().push(sheet);
                    }
                }

                for inj in self.profile.extensions.injections_for_url(probe, true) {
                    if inj.extension_id != summary.id {
                        continue;
                    }
                    let key = format!("{}:{:?}:{:?}", inj.extension_id, inj.script_files, inj.css_files);
                    if !seen_private.insert(key) {
                        continue;
                    }
                    if !inj.js.is_empty() {
                        let script = Rc::new(UserScript::new(inj.js.clone(), None));
                        self.user_content_private.add_script(script.clone());
                        self.injected_scripts_private.borrow_mut().push(script);
                    }
                    for (idx, css) in inj.css.iter().enumerate() {
                        let css_url = Url::parse(&format!(
                            "chrome-extension://{}/style-priv-{idx}.css",
                            inj.extension_id
                        ))
                        .unwrap_or_else(|_| Url::parse("about:blank").expect("valid URL"));
                        let sheet = Rc::new(UserStyleSheet::new(css.clone(), css_url));
                        self.user_content_private.add_stylesheet(sheet.clone());
                        self.injected_styles_private.borrow_mut().push(sheet);
                    }
                }
            }
        }
    }

    /// Creates a new browser tab (`WebView`) using Servo's per-WebView `private(is_private)`
    /// isolation and appropriate `UserContentManager`.
    pub fn create_tab(&self, url: Url, is_private: bool) -> WebView {
        self.create_tab_with_context(
            url,
            is_private,
            self.shared.default_rendering_context.clone(),
        )
    }

    /// Creates a new tab bound to a specific [`RenderingContext`].
    pub fn create_tab_with_context(
        &self,
        url: Url,
        is_private: bool,
        rendering_context: Rc<dyn RenderingContext>,
    ) -> WebView {
        let effective_private = is_private || self.profile.is_incognito;
        self.shared
            .trusted_navigation_urls
            .borrow_mut()
            .insert(url.as_str().to_string());

        let ucm = if effective_private {
            self.user_content_private.clone()
        } else {
            self.user_content_normal.clone()
        };

        let mut builder = WebViewBuilder::new(&self.servo, rendering_context)
            .url(url.clone())
            .private(effective_private)
            .hidpi_scale_factor(self.shared.hidpi_scale.get())
            .user_content_manager(ucm)
            .delegate(self.delegate.clone());
        if !self.shared.is_headless {
            builder = builder.clipboard_delegate(self.clipboard_delegate.clone());
        }
        let webview = builder.build();

        let id = webview.id();
        let _ = self.shared.numeric_tab_id(id);
        if effective_private {
            self.shared.rpc_ctx.register_private_webview(id);
        }

        let badge = self
            .profile
            .url_guard
            .classify_security_state(&url, false);
        let cached_tls = tls_cache_key(&url)
            .and_then(|key| self.shared.tls_cache.borrow().get(&key).cloned());
        let mut initial_meta = TabMetadata::new(id, url, effective_private, badge);
        initial_meta.tls_info = cached_tls;
        self.shared.tab_meta.borrow_mut().insert(id, initial_meta);

        self.shared.tabs.borrow_mut().push(webview.clone());
        self.activate_tab(id);
        self.apply_theme_to_webview(&webview);
        self.shared.sync_tab_snapshot();
        webview
    }

    /// Activates the tab with `id`, showing it and hiding inactive tabs.
    pub fn activate_tab(&self, id: WebViewId) {
        let prev_active = self.shared.active_tab_id.replace(Some(id));
        if prev_active != Some(id) {
            let mut active_menu = self.shared.active_context_menu.borrow_mut();
            if active_menu.as_ref().is_some_and(|(wv_id, _)| *wv_id != id)
                && let Some((_, menu)) = active_menu.take()
            {
                menu.dismiss();
            }
        }
        for wv in self.shared.tabs.borrow().iter() {
            if wv.id() == id {
                wv.show();
                wv.set_focused(true);
            } else {
                wv.hide();
                wv.set_focused(false);
            }
        }
        self.shared.needs_repaint.set(true);
        self.shared.needs_ui_update.set(true);
        self.shared.sync_tab_snapshot();
    }

    /// Activates tab by zero-based index.
    pub fn activate_tab_by_index(&self, index: usize) {
        let maybe_id = self.shared.tabs.borrow().get(index).map(WebView::id);
        if let Some(id) = maybe_id {
            self.activate_tab(id);
        }
    }

    /// Navigates `webview` to `url`, marking it as embedder-trusted.
    pub fn navigate_webview(&self, webview: &WebView, url: Url) {
        self.shared
            .trusted_navigation_urls
            .borrow_mut()
            .insert(url.as_str().to_string());
        self.shared.upgraded_hosts_in_flight.borrow_mut().clear();
        webview.load(url);
    }

    /// Navigates the currently active tab to `url`.
    pub fn navigate_active(&self, url: Url) {
        if let Some(wv) = self.active_webview() {
            self.navigate_webview(&wv, url);
        }
    }

    /// Closes a tab by [`WebViewId`]. Pushes non-private tabs onto the closed-tab stack for
    /// Reopen Closed Tab (`Ctrl/Cmd+Shift+T`) and automatically purges private data when the
    /// last private tab closes.
    pub fn close_tab(&self, id: WebViewId) {
        let closing_meta = self.shared.tab_meta.borrow().get(&id).cloned();
        let was_private = closing_meta.as_ref().is_some_and(|m| m.is_private);

        if !was_private
            && !self.profile.is_incognito
            && let Some(meta) = closing_meta
            && let Some(url) = meta.url
        {
            self.shared.closed_tabs.borrow_mut().push(url, meta.title);
        }

        self.shared.tabs.borrow_mut().retain(|wv| wv.id() != id);
        self.shared.tab_meta.borrow_mut().remove(&id);
        self.shared.tab_numeric_ids.borrow_mut().remove(&id);
        self.shared.embedder_controls.borrow_mut().remove(&id);
        {
            let mut active_menu = self.shared.active_context_menu.borrow_mut();
            if active_menu.as_ref().is_some_and(|(wv_id, _)| *wv_id == id)
                && let Some((_, menu)) = active_menu.take()
            {
                menu.dismiss();
            }
        }
        {
            let mut active_ime = self.shared.active_input_method.borrow_mut();
            if active_ime.as_ref().is_some_and(|(wv_id, _)| *wv_id == id) {
                *active_ime = None;
            }
        }
        self.shared.webdriver_load_senders.borrow_mut().remove(&id);
        self.shared.network_log.borrow_mut().remove(&id);
        self.shared
            .pending_permissions
            .borrow_mut()
            .retain(|p| p.webview_id != id);
        self.shared.rpc_ctx.unregister_private_webview(id);

        if self.shared.active_tab_id.get() == Some(id) {
            let next_active = self.shared.tabs.borrow().last().map(WebView::id);
            if let Some(next_id) = next_active {
                self.activate_tab(next_id);
            } else {
                self.shared.active_tab_id.set(None);
            }
        }

        if was_private {
            let any_private_left = self
                .shared
                .tab_meta
                .borrow()
                .values()
                .any(|m| m.is_private);
            if !any_private_left {
                self.purge_private_browsing_data();
            }
        }

        self.shared.needs_ui_update.set(true);
        self.shared.needs_repaint.set(true);
        self.shared.sync_tab_snapshot();
    }

    /// Reopens the most recently closed non-private tab (`Ctrl/Cmd+Shift+T`).
    pub fn reopen_closed_tab(&self) -> Option<WebView> {
        let entry = self.shared.closed_tabs.borrow_mut().pop()?;
        Some(self.create_tab(entry.url, false))
    }

    /// Returns the number of tabs currently available in the closed-tab stack.
    pub fn closed_tabs_count(&self) -> usize {
        self.shared.closed_tabs.borrow().len()
    }

    /// Returns the title of the most recently closed tab, if any.
    pub fn last_closed_tab_title(&self) -> Option<String> {
        self.shared
            .closed_tabs
            .borrow()
            .peek()
            .map(|e| e.title.clone())
    }

    /// Duplicates the tab identified by `id` in a new tab preserving its URL and privacy mode.
    pub fn duplicate_tab(&self, id: WebViewId) -> Option<WebView> {
        let meta = self.shared.tab_meta.borrow().get(&id).cloned()?;
        let url = meta
            .url
            .unwrap_or_else(|| Url::parse("astralis://newtab").expect("valid URL"));
        Some(self.create_tab(url, meta.is_private))
    }

    /// Duplicates the currently active tab in a new tab.
    pub fn duplicate_active_tab(&self) -> Option<WebView> {
        let active_id = self.shared.active_tab_id.get()?;
        self.duplicate_tab(active_id)
    }

    /// Returns engine-observed network events for `id` (navigations, blocks, upgrades).
    pub fn network_log_for_tab(&self, id: WebViewId) -> Vec<EngineNetworkRecord> {
        self.shared
            .network_log
            .borrow()
            .get(&id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Clears engine-observed network events for `id`.
    pub fn clear_network_log(&self, id: WebViewId) {
        self.shared.network_log.borrow_mut().remove(&id);
    }

    /// Evaluates JavaScript on `webview` and marks the desktop UI dirty when the callback fires
    /// so DevTools, Find-in-Page, and View Source repaint immediately without polling.
    pub fn eval_js_with_ui_notify(
        &self,
        webview: &WebView,
        script: String,
        callback: impl FnOnce(std::result::Result<JSValue, servo::JavaScriptEvaluationError>) + 'static,
    ) {
        let shared = Rc::clone(&self.shared);
        webview.evaluate_javascript(script, move |result| {
            callback(result);
            shared.needs_ui_update.set(true);
        });
    }

    /// Captures a viewport screenshot of `webview` and marks the desktop UI dirty when ready.
    pub fn take_screenshot_with_ui_notify(
        &self,
        webview: &WebView,
        callback: impl FnOnce(std::result::Result<image::RgbaImage, ScreenshotCaptureError>) + 'static,
    ) {
        let shared = Rc::clone(&self.shared);
        webview.take_screenshot(None, move |result| {
            callback(result);
            shared.needs_ui_update.set(true);
        });
    }

    /// Stores captured HTML source for View Source (`Ctrl/Cmd+U`) and returns its `astralis://source?id=...` URL.
    pub fn store_view_source(&self, url: String, html: String) -> Url {
        let id = self.shared.rpc_ctx.store_view_source(url, html);
        Url::parse(&format!("astralis://source?id={id}"))
            .unwrap_or_else(|_| Url::parse("astralis://source").expect("valid URL"))
    }

    /// Stores a sanitized article snapshot for Reading Mode (`Alt+Shift+R`) and returns its lookup ID.
    pub fn store_reader_document(&self, doc: ReaderDocument) -> String {
        self.shared.rpc_ctx.store_reader_document(doc)
    }

    /// Stores parsed TLS connection metadata for `(host, port)` (e.g. from fallback TLS inspection)
    /// and attaches it to any matching open HTTPS tabs.
    pub fn set_tab_tls_info(&self, host: &str, port: u16, info: TlsConnectionInfo) {
        let normalized = host.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return;
        }
        let key = (normalized, port);
        self.shared
            .tls_cache
            .borrow_mut()
            .insert(key.clone(), info.clone());
        for meta in self.shared.tab_meta.borrow_mut().values_mut() {
            if meta.url.as_ref().and_then(tls_cache_key).as_ref() == Some(&key) {
                meta.tls_info = Some(info.clone());
            }
        }
        self.shared.needs_ui_update.set(true);
    }

    /// Returns cached TLS metadata for `(host, port)`, if available.
    pub fn cached_tls_info(&self, host: &str, port: u16) -> Option<TlsConnectionInfo> {
        let normalized = host.trim().to_ascii_lowercase();
        self.shared
            .tls_cache
            .borrow()
            .get(&(normalized, port))
            .cloned()
    }

    /// Returns `true` if a right-click [`ContextMenu`] is currently active for the active tab.
    pub fn has_active_context_menu(&self) -> bool {
        let active_id = self.shared.active_tab_id.get();
        self.shared
            .active_context_menu
            .borrow()
            .as_ref()
            .is_some_and(|(wv_id, _)| active_id == Some(*wv_id))
    }

    /// Borrows the active tab's open [`ContextMenu`] for rendering without removing it.
    pub fn with_active_context_menu<R>(
        &self,
        f: impl FnOnce(WebViewId, &ContextMenu) -> R,
    ) -> Option<R> {
        let active_id = self.shared.active_tab_id.get()?;
        let guard = self.shared.active_context_menu.borrow();
        let (wv_id, menu) = guard.as_ref()?;
        if *wv_id != active_id {
            return None;
        }
        Some(f(*wv_id, menu))
    }

    /// Dismisses any currently open right-click context menu and notifies Servo.
    pub fn dismiss_active_context_menu(&self) {
        if let Some((_, menu)) = self.shared.active_context_menu.borrow_mut().take() {
            menu.dismiss();
            self.shared.needs_ui_update.set(true);
        }
    }

    /// Executes a built-in Servo [`ContextMenuAction`] on the active context menu and closes it.
    pub fn select_active_context_menu_action(&self, action: ContextMenuAction) {
        if let Some((_, menu)) = self.shared.active_context_menu.borrow_mut().take() {
            menu.select(action);
            self.shared.needs_ui_update.set(true);
        }
    }

    /// Closes every open private (incognito) tab and wipes all Servo & profile private data.
    pub fn close_all_private_tabs(&self) {
        let private_ids: Vec<WebViewId> = self
            .shared
            .tab_meta
            .borrow()
            .iter()
            .filter_map(|(&id, meta)| meta.is_private.then_some(id))
            .collect();

        for id in private_ids {
            self.shared.tabs.borrow_mut().retain(|wv| wv.id() != id);
            self.shared.tab_meta.borrow_mut().remove(&id);
            self.shared.tab_numeric_ids.borrow_mut().remove(&id);
            self.shared.embedder_controls.borrow_mut().remove(&id);
            {
                let mut active_menu = self.shared.active_context_menu.borrow_mut();
                if active_menu.as_ref().is_some_and(|(wv_id, _)| *wv_id == id)
                    && let Some((_, menu)) = active_menu.take()
                {
                    menu.dismiss();
                }
            }
            {
                let mut active_ime = self.shared.active_input_method.borrow_mut();
                if active_ime.as_ref().is_some_and(|(wv_id, _)| *wv_id == id) {
                    *active_ime = None;
                }
            }
            self.shared.rpc_ctx.unregister_private_webview(id);
        }

        if self
            .shared
            .active_tab_id
            .get()
            .is_some_and(|aid| !self.shared.tab_meta.borrow().contains_key(&aid))
        {
            let next = self.shared.tabs.borrow().last().map(WebView::id);
            if let Some(next_id) = next {
                self.activate_tab(next_id);
            } else {
                self.shared.active_tab_id.set(None);
            }
        }

        self.purge_private_browsing_data();
        self.shared.needs_ui_update.set(true);
        self.shared.sync_tab_snapshot();
    }

    /// Clears all Servo private cookies/storage and Astralis profile incognito state.
    pub fn purge_private_browsing_data(&self) {
        self.servo.site_data_manager().clear_private_data();
        self.profile.clear_incognito();
    }

    /// Returns a cloned handle to the currently active [`WebView`], if any.
    pub fn active_webview(&self) -> Option<WebView> {
        let active = self.shared.active_tab_id.get()?;
        self.webview_by_id(active)
    }

    /// Looks up an open [`WebView`] by [`WebViewId`].
    pub fn webview_by_id(&self, id: WebViewId) -> Option<WebView> {
        self.shared
            .tabs
            .borrow()
            .iter()
            .find(|wv| wv.id() == id)
            .cloned()
    }

    /// Returns snapshots of all open tabs in creation order.
    pub fn tabs_metadata(&self) -> Vec<TabMetadata> {
        let tabs = self.shared.tabs.borrow();
        let meta = self.shared.tab_meta.borrow();
        tabs.iter()
            .filter_map(|wv| meta.get(&wv.id()).cloned())
            .collect()
    }

    /// Returns all open [`WebViewId`]s in creation order.
    pub fn all_webview_ids(&self) -> Vec<WebViewId> {
        self.shared.tabs.borrow().iter().map(WebView::id).collect()
    }

    /// Returns the currently active tab's [`TabMetadata`], if any.
    pub fn active_tab_metadata(&self) -> Option<TabMetadata> {
        let active = self.shared.active_tab_id.get()?;
        self.shared.tab_meta.borrow().get(&active).cloned()
    }

    /// Returns whether the currently active tab is private/incognito.
    pub fn is_active_tab_private(&self) -> bool {
        self.profile.is_incognito
            || self
                .active_tab_metadata()
                .is_some_and(|m| m.is_private)
    }

    /// Updates zoom for the active tab, clamping to `[0.25, 4.0]`.
    pub fn set_active_zoom(&self, zoom: f32) {
        let clamped = zoom.clamp(0.25, 4.0);
        if let Some(wv) = self.active_webview() {
            wv.set_page_zoom(clamped);
            if let Some(meta) = self.shared.tab_meta.borrow_mut().get_mut(&wv.id()) {
                meta.page_zoom = clamped;
            }
            self.shared.needs_ui_update.set(true);
            self.shared.needs_repaint.set(true);
        }
    }

    /// Notifies all WebViews of the active Astralis theme's Light/Dark color-scheme preference.
    pub fn notify_all_webviews_theme(&self) {
        for wv in self.shared.tabs.borrow().iter() {
            self.apply_theme_to_webview(wv);
        }
    }

    /// Reloads all open internal `astralis://` tabs without holding `tabs` borrows across
    /// `WebView::reload()`, ensuring updated theme variables, bookmarks, and Top 5 visited sites
    /// render immediately.
    pub fn reload_internal_pages(&self) {
        let internal_webviews: Vec<WebView> = {
            let tabs = self.shared.tabs.borrow();
            let meta = self.shared.tab_meta.borrow();
            tabs.iter()
                .filter(|wv| {
                    let meta_is_internal = meta
                        .get(&wv.id())
                        .and_then(|m| m.url.as_ref())
                        .is_some_and(|u| u.scheme().eq_ignore_ascii_case("astralis"));
                    meta_is_internal
                        || wv
                            .url()
                            .is_some_and(|u| u.scheme().eq_ignore_ascii_case("astralis"))
                })
                .cloned()
                .collect()
        };
        if !internal_webviews.is_empty() {
            for wv in internal_webviews {
                wv.reload();
            }
            self.shared.needs_repaint.set(true);
            self.shared.needs_ui_update.set(true);
        }
    }

    fn apply_theme_to_webview(&self, webview: &WebView) {
        let servo_theme = match self.profile.themes.read().active_theme().variant {
            astralis_theme::ThemeVariant::Light => ServoTheme::Light,
            astralis_theme::ThemeVariant::Dark => ServoTheme::Dark,
        };
        webview.notify_theme_change(servo_theme);
    }

    /// Updates window geometry & HiDPI scale factor used by Servo layout & WebDriver.
    pub fn update_screen_geometry(
        &self,
        geometry: ScreenGeometry,
        hidpi_scale: Scale<f32, DeviceIndependentPixel, DevicePixel>,
    ) {
        self.shared.screen_geometry.set(geometry);
        self.shared.hidpi_scale.set(hidpi_scale);
        for wv in self.shared.tabs.borrow().iter() {
            wv.set_hidpi_scale_factor(hidpi_scale);
        }
    }

    /// Spins Servo's event loop and flushes deferred navigations, closures, and extension tab actions.
    pub fn spin_event_loop(&self) {
        self.servo.spin_event_loop();

        // Execute deferred navigations (e.g., HTTPS-First upgrades or blocked interstitials).
        let navs: Vec<_> = self.shared.deferred_navigations.borrow_mut().drain(..).collect();
        for (wv_id, url) in navs {
            if let Some(wv) = self.webview_by_id(wv_id) {
                self.navigate_webview(&wv, url);
            }
        }

        // Execute deferred tab closes.
        let closes: Vec<_> = self.shared.deferred_closes.borrow_mut().drain(..).collect();
        for wv_id in closes {
            self.close_tab(wv_id);
        }

        // Execute extension `chrome.tabs.*` mutations queued from networking threads.
        let ext_actions: Vec<_> = self
            .shared
            .tab_snapshot
            .pending_tab_actions
            .lock()
            .drain(..)
            .collect();
        for action in ext_actions {
            match action {
                ExtensionTabAction::Create(url, is_priv) => {
                    self.create_tab(url, is_priv);
                }
                ExtensionTabAction::Update(wv_id, url) => {
                    if let Some(wv) = self.webview_by_id(wv_id) {
                        self.navigate_webview(&wv, url);
                    }
                }
                ExtensionTabAction::Remove(ids) => {
                    for id in ids {
                        self.close_tab(id);
                    }
                }
            }
        }
    }

    /// Synchronizes all normal-session cookies from Servo's [`SiteDataManager`] into
    /// Astralis's AEAD-encrypted [`EncryptedCookieStore`].
    pub fn sync_cookies_to_encrypted_store(&self) {
        if self.profile.is_incognito {
            return;
        }
        let sdm = self.servo.site_data_manager();
        let sites = sdm.site_data(StorageType::Cookies);
        let now = OffsetDateTime::now_utc().unix_timestamp();

        for site in sites {
            let domain = site.name();
            if domain.is_empty() {
                continue;
            }
            for scheme in ["https", "http"] {
                let Ok(probe_url) = Url::parse(&format!("{scheme}://{domain}/")) else {
                    continue;
                };
                let cookies = sdm.cookies_for_url(probe_url, CookieSource::HTTP);
                for c in cookies {
                    let stored = cookie_to_stored(&c, &domain, now);
                    self.profile.cookies.set_cookie(stored);
                }
            }
        }
        if let Err(err) = self.profile.cookies.save() {
            warn!("Failed to persist encrypted cookies: {err}");
        }
    }

    /// Restores persisted non-expired cookies from Astralis's [`EncryptedCookieStore`] into
    /// Servo's public [`SiteDataManager`] at startup.
    pub fn restore_cookies_from_encrypted_store(&self) {
        if self.profile.is_incognito {
            return;
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let sdm = self.servo.site_data_manager();
        let mut restored = 0usize;

        for stored in self.profile.cookies.all_cookies() {
            if stored.is_expired(now) {
                continue;
            }
            let scheme = if stored.secure { "https" } else { "http" };
            let Ok(url) = Url::parse(&format!("{scheme}://{}{}", stored.domain, stored.path))
            else {
                continue;
            };
            let servo_cookie = stored_to_cookie(&stored);
            sdm.set_cookie_for_url(url, servo_cookie, None);
            restored += 1;
        }
        if restored > 0 {
            info!("Restored {restored} encrypted cookies into Servo");
        }
    }

    /// Clears all cookies from both Servo and the encrypted cookie store.
    pub fn clear_all_cookies(&self) {
        self.servo.site_data_manager().clear_cookies(None);
        self.profile.cookies.clear_all();
        let _ = self.profile.cookies.save();
    }

    /// Triggers Servo's asynchronous `create_memory_report` and stores a formatted summary.
    pub fn request_memory_report(&self) {
        let slot = Arc::clone(&self.shared.last_memory_report);
        *slot.lock() = Some("Collecting Servo memory report...".to_string());
        if let Ok(callback) = GenericCallback::new(move |res: Result<MemoryReportResult, _>| {
            let text = match res {
                Ok(report) => format_memory_report(&report),
                Err(err) => format!("Memory report failed: {err:?}"),
            };
            *slot.lock() = Some(text);
        }) {
            self.servo.create_memory_report(callback);
        }
    }

    /// Returns the most recently collected Servo memory report text, if any.
    pub fn latest_memory_report(&self) -> Option<String> {
        self.shared.last_memory_report.lock().clone()
    }

    /// Returns whether any WebView requested repainting since the last check.
    pub fn take_needs_repaint(&self) -> bool {
        self.shared.needs_repaint.replace(false)
    }

    /// Returns whether chrome UI state changed since the last check.
    pub fn take_needs_ui_update(&self) -> bool {
        self.shared.needs_ui_update.replace(false)
    }

    /// Returns whether any WebView cursor changed since the last check (without marking `egui` dirty).
    pub fn take_needs_cursor_update(&self) -> bool {
        self.shared.needs_cursor_update.replace(false)
    }

    /// Drains all queued Servo download lifecycle events since the last call.
    pub fn drain_download_events(&self) -> Vec<(WebViewId, DownloadId, DownloadEvent)> {
        self.shared.pending_downloads.borrow_mut().drain(..).collect()
    }

    /// Drains all queued clipboard operations for execution on the native window-bound clipboard.
    pub fn drain_clipboard_ops(&self) -> Vec<PendingClipboardOp> {
        self.shared
            .pending_clipboard_ops
            .borrow_mut()
            .drain(..)
            .collect()
    }

    /// Drains all queued autofill lifecycle events since the last call.
    pub fn drain_autofill_events(&self) -> Vec<AutofillEngineEvent> {
        self.shared.autofill_events.borrow_mut().drain(..).collect()
    }

    /// Returns the stable numeric tab ID assigned to `webview_id`.
    pub fn numeric_tab_id(&self, webview_id: WebViewId) -> u64 {
        self.shared.numeric_tab_id(webview_id)
    }

    /// Returns the stable numeric tab ID of the currently active tab, if any.
    pub fn active_tab_numeric_id(&self) -> Option<u64> {
        self.shared
            .active_tab_id
            .get()
            .map(|id| self.shared.numeric_tab_id(id))
    }

    /// Looks up an open [`WebView`] by its numeric tab ID.
    pub fn webview_by_numeric_id(&self, tab_id: u64) -> Option<WebView> {
        let wv_id = self
            .shared
            .tab_numeric_ids
            .borrow()
            .iter()
            .find_map(|(&wv, &num)| (num == tab_id).then_some(wv))?;
        self.webview_by_id(wv_id)
    }

    /// Returns a snapshot of the active [`InputMethodControl`] if it belongs to `tab_id`.
    pub fn active_input_method_for_tab(&self, tab_id: u64) -> Option<ActiveInputMethodSnapshot> {
        let guard = self.shared.active_input_method.borrow();
        let (wv_id, ime) = guard.as_ref()?;
        let ime_tab_id = self.shared.numeric_tab_id(*wv_id);
        if ime_tab_id != tab_id {
            return None;
        }
        Some(ActiveInputMethodSnapshot {
            webview_id: *wv_id,
            tab_id: ime_tab_id,
            control_id: ime.id(),
            input_method_type: ime.input_method_type(),
            position: ime.position(),
            multiline: ime.multiline(),
        })
    }

    /// Returns a snapshot of the active [`InputMethodControl`] for the currently active tab, if any.
    pub fn active_input_method_snapshot(&self) -> Option<ActiveInputMethodSnapshot> {
        let active_id = self.shared.active_tab_id.get()?;
        let guard = self.shared.active_input_method.borrow();
        let (wv_id, ime) = guard.as_ref()?;
        if *wv_id != active_id {
            return None;
        }
        let tab_id = self.shared.numeric_tab_id(*wv_id);
        Some(ActiveInputMethodSnapshot {
            webview_id: *wv_id,
            tab_id,
            control_id: ime.id(),
            input_method_type: ime.input_method_type(),
            position: ime.position(),
            multiline: ime.multiline(),
        })
    }

    /// Marks the application for graceful exit.
    pub fn request_exit(&self) {
        self.shared.exit_requested.set(true);
    }

    /// Returns `true` if exit has been requested.
    pub fn is_exit_requested(&self) -> bool {
        self.shared.exit_requested.get()
    }

    // --- Embedder Control & WebDriver Prompt Helpers ---

    /// Returns the WebDriver prompt type of the newest active embedder control for `webview_id`.
    pub fn current_user_prompt_type(&self, webview_id: WebViewId) -> Option<WebDriverUserPrompt> {
        let map = self.shared.embedder_controls.borrow();
        match map.get(&webview_id)?.last()? {
            EmbedderControl::SimpleDialog(SimpleDialog::Alert(..)) => {
                Some(WebDriverUserPrompt::Alert)
            }
            EmbedderControl::SimpleDialog(SimpleDialog::Confirm(..)) => {
                Some(WebDriverUserPrompt::Confirm)
            }
            EmbedderControl::SimpleDialog(SimpleDialog::Prompt(..)) => {
                Some(WebDriverUserPrompt::Prompt)
            }
            EmbedderControl::FilePicker(..) => Some(WebDriverUserPrompt::File),
            _ => None,
        }
    }

    /// Responds to the newest `SimpleDialog` on `webview_id` per WebDriver semantics.
    pub fn respond_to_active_simple_dialog(
        &self,
        webview_id: WebViewId,
        action: WebDriverUserPromptAction,
    ) -> Option<String> {
        let mut map = self.shared.embedder_controls.borrow_mut();
        let controls = map.get_mut(&webview_id)?;
        let Some(EmbedderControl::SimpleDialog(dialog)) = controls.last() else {
            return None;
        };
        let message = dialog.message().to_owned();
        if action == WebDriverUserPromptAction::Ignore {
            return Some(message);
        }
        let Some(EmbedderControl::SimpleDialog(dialog)) = controls.pop() else {
            return None;
        };
        match action {
            WebDriverUserPromptAction::Accept => dialog.confirm(),
            WebDriverUserPromptAction::Dismiss => dialog.dismiss(),
            WebDriverUserPromptAction::Ignore => unreachable!(),
        }
        Some(message)
    }

    /// Returns the message text of the newest active `SimpleDialog` on `webview_id`.
    pub fn newest_dialog_message(&self, webview_id: WebViewId) -> Option<String> {
        let map = self.shared.embedder_controls.borrow();
        match map.get(&webview_id)?.last()? {
            EmbedderControl::SimpleDialog(dialog) => Some(dialog.message().to_owned()),
            _ => None,
        }
    }

    /// Sets the text input value of the newest active `PromptDialog` on `webview_id`.
    pub fn set_newest_prompt_text(&self, webview_id: WebViewId, text: &str) {
        let mut map = self.shared.embedder_controls.borrow_mut();
        if let Some(controls) = map.get_mut(&webview_id)
            && let Some(EmbedderControl::SimpleDialog(SimpleDialog::Prompt(prompt))) =
                controls.last_mut()
        {
            prompt.set_current_value(text);
        }
    }

    /// Dismisses any pending embedder controls for `webview_id` (e.g., before navigation).
    pub fn dismiss_controls_for_webview(&self, webview_id: WebViewId) {
        self.shared.embedder_controls.borrow_mut().remove(&webview_id);
        {
            let mut active_menu = self.shared.active_context_menu.borrow_mut();
            if active_menu
                .as_ref()
                .is_some_and(|(wv_id, _)| *wv_id == webview_id)
                && let Some((_, menu)) = active_menu.take()
            {
                menu.dismiss();
            }
        }
        {
            let mut active_ime = self.shared.active_input_method.borrow_mut();
            if active_ime
                .as_ref()
                .is_some_and(|(wv_id, _)| *wv_id == webview_id)
            {
                *active_ime = None;
            }
        }
    }

    /// Registers a WebDriver load-status sender for `webview_id`.
    pub fn set_webdriver_load_sender(
        &self,
        webview_id: WebViewId,
        sender: GenericSender<WebDriverLoadStatusMessage>,
    ) {
        self.shared
            .webdriver_load_senders
            .borrow_mut()
            .insert(webview_id, sender);
    }

    /// Removes a WebDriver load-status sender for `webview_id`.
    pub fn remove_webdriver_load_sender(&self, webview_id: WebViewId) {
        self.shared
            .webdriver_load_senders
            .borrow_mut()
            .remove(&webview_id);
    }

    /// Records a pending WebDriver input event completion channel.
    pub fn track_webdriver_input_event(
        &self,
        event_id: InputEventId,
        webview_id: WebViewId,
        sender: Sender<()>,
    ) {
        self.shared
            .pending_webdriver_events
            .borrow_mut()
            .insert(event_id, (webview_id, sender));
    }

    /// Sets or clears the WebDriver script-evaluation interrupt sender.
    pub fn set_script_interrupt_sender(&self, sender: Option<GenericSender<WebDriverJSResult>>) {
        *self.shared.script_interrupt_sender.borrow_mut() = sender;
    }

    /// Returns the custom stylesheets loaded from CLI `--user-stylesheet`.
    pub fn custom_stylesheets(&self) -> &[Rc<UserStyleSheet>] {
        &self.custom_stylesheets
    }

    /// Performs clean shutdown: syncs cookies, clears private browsing data, and flushes profile.
    pub fn shutdown(&self) {
        self.dismiss_active_context_menu();
        *self.shared.active_input_method.borrow_mut() = None;
        self.sync_cookies_to_encrypted_store();
        self.purge_private_browsing_data();
        self.shared.tabs.borrow_mut().clear();
        self.profile.shutdown();
    }
}

fn tls_cache_key(url: &Url) -> Option<(String, u16)> {
    if !url.scheme().eq_ignore_ascii_case("https") {
        return None;
    }
    let host = url.host_str()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default().unwrap_or(443);
    Some((host, port))
}

fn convert_servo_tls_info(info: &TlsSecurityInfo) -> TlsConnectionInfo {
    TlsConnectionInfo {
        protocol_version: info.protocol_version.as_ref().map(|v| format!("{v:?}")),
        cipher_suite: info.cipher_suite.as_ref().map(|c| format!("{c:?}")),
        kea_group: info.kea_group_name.as_ref().map(|g| format!("{g:?}")),
        alpn: info.alpn_protocol.clone(),
        hsts: info.hsts,
        used_ech: info.used_ech,
        verified: matches!(info.state, TlsSecurityState::Secure),
        chain: parse_x509_chain(&info.certificate_chain_der),
    }
}

fn fallback_title_for_url(url: &Url, is_private: bool) -> String {
    if url.scheme().eq_ignore_ascii_case("astralis") {
        let slug = crate::protocols::extract_internal_page_name(url);
        return match slug.as_str() {
            "newtab" => {
                if is_private {
                    "Private Tab".to_string()
                } else {
                    "New Tab".to_string()
                }
            }
            "incognito" => "Private Tab".to_string(),
            "settings" => "Settings".to_string(),
            "about" => "About Astralis".to_string(),
            "bookmarks" => "Bookmarks".to_string(),
            "history" => "History".to_string(),
            "passwords" => "Passwords & Passkeys".to_string(),
            "extensions" => "Extensions".to_string(),
            "themes" => "Themes".to_string(),
            "security" => "Security & Privacy".to_string(),
            "source" => "View Source".to_string(),
            "reader" => "Reading Mode".to_string(),
            "blocked" => "Connection Blocked".to_string(),
            _ => "Astralis".to_string(),
        };
    }
    url.host_str()
        .map(str::to_string)
        .unwrap_or_else(|| url.as_str().to_string())
}

fn build_blocked_url(blocked: &Url, reason: &str) -> Option<Url> {
    let mut url = Url::parse("astralis://blocked").ok()?;
    url.query_pairs_mut()
        .append_pair("url", blocked.as_str())
        .append_pair("reason", reason);
    Some(url)
}

fn probe_url_for_pattern(pattern: &str) -> Option<Url> {
    if pattern == "<all_urls>" {
        return Url::parse("https://example.com/").ok();
    }
    let candidate = pattern
        .replace("*://", "https://")
        .replace("*.", "sub.")
        .replace('*', "path");
    Url::parse(&candidate)
        .ok()
        .or_else(|| Url::parse("https://example.com/").ok())
}

/// Blocks a web resource load cleanly: blocked subframes (`<iframe>`/`<frame>`) finish with an
/// empty `200 OK` HTML document so Servo commits an inert blank frame and immediately releases the
/// parent `HTMLIFrameElement::load_blocker` (unlike HTTP 204 or `.cancel()`, which abort commit);
/// scripts/fetch/XHR/images cancel so `onerror` / Promise rejection semantics stay intact.
fn block_web_resource_load(load: WebResourceLoad, url: Url, resource_type: ResourceType) {
    if matches!(resource_type, ResourceType::SubFrame) {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        load.intercept(
            WebResourceResponse::new(url)
                .status_code(StatusCode::OK)
                .headers(headers),
        )
        .finish();
    } else {
        load.intercept(WebResourceResponse::new(url).status_code(StatusCode::FORBIDDEN))
            .cancel();
    }
}

fn destination_to_resource_type(destination: &impl std::fmt::Debug, is_main_frame: bool) -> ResourceType {
    if is_main_frame {
        return ResourceType::MainFrame;
    }
    match format!("{destination:?}").as_str() {
        "Document" => ResourceType::MainFrame,
        "IFrame" | "Iframe" | "Frame" => ResourceType::SubFrame,
        "Style" => ResourceType::Stylesheet,
        "Script" | "Worker" | "SharedWorker" | "ServiceWorker" => ResourceType::Script,
        "Image" => ResourceType::Image,
        "Font" => ResourceType::Font,
        "Object" | "Embed" => ResourceType::Object,
        "Audio" | "Video" | "Track" => ResourceType::Media,
        "None" => ResourceType::Xmlhttprequest,
        _ => ResourceType::Other,
    }
}

fn servo_permission_to_kind(feature: PermissionFeature) -> Option<PermissionKind> {
    match feature {
        PermissionFeature::Geolocation => Some(PermissionKind::Geolocation),
        PermissionFeature::Notifications | PermissionFeature::Push => {
            Some(PermissionKind::Notifications)
        }
        PermissionFeature::Camera => Some(PermissionKind::Camera),
        PermissionFeature::Microphone => Some(PermissionKind::Microphone),
        PermissionFeature::Bluetooth => Some(PermissionKind::Bluetooth),
        _ => None,
    }
}

fn cookie_to_stored(cookie: &Cookie<'static>, fallback_domain: &str, now_unix: i64) -> StoredCookie {
    let raw_domain = cookie.domain().unwrap_or(fallback_domain);
    let domain = raw_domain.trim_start_matches('.').to_ascii_lowercase();
    let host_only = cookie.domain().is_none();
    let same_site = match cookie.same_site() {
        Some(SameSite::Strict) => SameSitePolicy::Strict,
        Some(SameSite::None) => SameSitePolicy::None,
        Some(SameSite::Lax) | None => SameSitePolicy::Lax,
    };
    let expires_unix = cookie.expires_datetime().map(|dt| dt.unix_timestamp());

    StoredCookie {
        name: cookie.name().to_string(),
        value: cookie.value().to_string(),
        domain,
        path: cookie.path().unwrap_or("/").to_string(),
        expires_unix,
        secure: cookie.secure().unwrap_or(false),
        http_only: cookie.http_only().unwrap_or(false),
        same_site,
        host_only,
        created_unix: now_unix,
        last_access_unix: now_unix,
    }
}

fn stored_to_cookie(stored: &StoredCookie) -> Cookie<'static> {
    let mut builder = Cookie::build((stored.name.clone(), stored.value.clone()))
        .path(stored.path.clone())
        .secure(stored.secure)
        .http_only(stored.http_only)
        .same_site(match stored.same_site {
            SameSitePolicy::Strict => SameSite::Strict,
            SameSitePolicy::Lax => SameSite::Lax,
            SameSitePolicy::None => SameSite::None,
        });
    if !stored.host_only {
        builder = builder.domain(stored.domain.clone());
    }
    if let Some(exp) = stored.expires_unix
        && let Ok(dt) = OffsetDateTime::from_unix_timestamp(exp)
    {
        builder = builder.expires(Expiration::DateTime(dt));
    }
    builder.build()
}

fn format_memory_report(report: &MemoryReportResult) -> String {
    let mut lines = Vec::new();
    for proc_rep in &report.results {
        let role = if proc_rep.is_main_process {
            "Main Process"
        } else {
            "Content Process"
        };
        let total_bytes: usize = proc_rep.reports.iter().map(|r| r.size).sum();
        lines.push(format!(
            "{role} (PID {}): {:.2} MiB across {} entries",
            proc_rep.pid,
            total_bytes as f64 / (1024.0 * 1024.0),
            proc_rep.reports.len(),
        ));
        let mut sorted: Vec<_> = proc_rep.reports.iter().collect();
        sorted.sort_by_key(|r| std::cmp::Reverse(r.size));
        for entry in sorted.into_iter().take(6) {
            lines.push(format!(
                "  - {}: {:.2} MiB",
                entry.path.join("/"),
                entry.size as f64 / (1024.0 * 1024.0),
            ));
        }
    }
    if lines.is_empty() {
        "No memory reports returned.".to_string()
    } else {
        lines.join("\n")
    }
}

/// Computes a default [`DeviceIntRect`] for a viewport of `(width, height)`.
pub fn make_screen_geometry(width: u32, height: u32) -> ScreenGeometry {
    let size = Size2D::new(width as i32, height as i32);
    ScreenGeometry {
        size,
        available_size: size,
        window_rect: DeviceIntRect::from_origin_and_size(DeviceIntPoint::zero(), size),
    }
}

fn resource_type_label(rt: ResourceType) -> &'static str {
    match rt {
        ResourceType::MainFrame => "document",
        ResourceType::SubFrame => "subframe",
        ResourceType::Stylesheet => "stylesheet",
        ResourceType::Script => "script",
        ResourceType::Image => "image",
        ResourceType::Font => "font",
        ResourceType::Object => "object",
        ResourceType::Media => "media",
        ResourceType::Xmlhttprequest => "xhr",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_tab_stack_lifo_reopen_and_capacity_limit() {
        let mut stack = ClosedTabStack::with_capacity(2);
        assert!(stack.is_empty());
        assert_eq!(stack.pop(), None);

        // `about:blank` should be ignored.
        stack.push(Url::parse("about:blank").unwrap(), "Blank".into());
        assert!(stack.is_empty());

        stack.push(Url::parse("https://one.example/").unwrap(), "One".into());
        stack.push(Url::parse("https://two.example/").unwrap(), "Two".into());
        stack.push(Url::parse("https://three.example/").unwrap(), "Three".into());

        // Capacity 2 evicts oldest ("One").
        assert_eq!(stack.len(), 2);
        assert_eq!(stack.peek().unwrap().title, "Three");

        let first = stack.pop().unwrap();
        assert_eq!(first.url.as_str(), "https://three.example/");
        assert_eq!(first.title, "Three");

        let second = stack.pop().unwrap();
        assert_eq!(second.url.as_str(), "https://two.example/");
        assert!(stack.is_empty());
        assert_eq!(stack.pop(), None);
    }

    #[test]
    fn tls_helpers_and_reader_fallback_title_work() {
        assert_eq!(
            tls_cache_key(&Url::parse("https://Example.ORG/path").unwrap()),
            Some(("example.org".to_string(), 443))
        );
        assert_eq!(
            tls_cache_key(&Url::parse("https://localhost:8443/app").unwrap()),
            Some(("localhost".to_string(), 8443))
        );
        assert_eq!(tls_cache_key(&Url::parse("http://example.org/").unwrap()), None);
        assert_eq!(tls_cache_key(&Url::parse("astralis://newtab").unwrap()), None);

        let info = TlsSecurityInfo {
            state: TlsSecurityState::Secure,
            alpn_protocol: Some("h2".to_string()),
            hsts: true,
            used_ech: true,
            ..TlsSecurityInfo::default()
        };
        let converted = convert_servo_tls_info(&info);
        assert!(converted.verified);
        assert_eq!(converted.alpn.as_deref(), Some("h2"));
        assert!(converted.hsts);
        assert!(converted.used_ech);
        assert!(converted.chain.is_empty());

        let reader_url = Url::parse("astralis://reader?id=abc").unwrap();
        assert_eq!(fallback_title_for_url(&reader_url, false), "Reading Mode");
    }
}
