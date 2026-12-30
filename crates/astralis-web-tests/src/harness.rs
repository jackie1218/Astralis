//! Headless Servo test harness and spec suite runner.
//!
//! Enforces Servo's single-process SpiderMonkey initialization invariant: each integration
//! test binary constructs a single [`SpecHarness`] and executes all domain specs sequentially
//! with fresh [`WebView`] instances.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dpi::PhysicalSize;
use serde_json::Value as JsonValue;
use servo::protocol_handler::ProtocolRegistry;
use servo::{
    ClipboardDelegate, ConsoleLogLevel, DevicePoint, DownloadEvent, DownloadId, EventLoopWaker,
    InputEvent, InputEventId, InputEventResult, JSValue, Key, KeyState, KeyboardEvent, LoadStatus,
    MouseButton, MouseButtonAction, MouseButtonEvent, MouseMoveEvent, Preferences,
    RenderingContext, RgbaImage, Servo, ServoBuilder, SoftwareRenderingContext, UserContentManager,
    WebResourceLoad, WebView, WebViewBuilder, WebViewDelegate,
};
use url::Url;

use crate::server::TestServer;

/// Default timeout for waiting on page loads, frames, or async JavaScript evaluation.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(25);

/// Optional resource-interception callback wired into [`TestWebViewDelegate::load_web_resource`].
pub type WebResourceInterceptor = Rc<dyn Fn(WebView, WebResourceLoad)>;

#[derive(Clone)]
struct HarnessEventLoopWaker(Arc<AtomicBool>);

impl EventLoopWaker for HarnessEventLoopWaker {
    fn clone_box(&self) -> Box<dyn EventLoopWaker> {
        Box::new(self.clone())
    }

    fn wake(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Reusable [`WebViewDelegate`] tracking load completion, frame readiness, crashes,
/// console output, and optional HTTP resource interception.
#[derive(Default)]
pub struct TestWebViewDelegate {
    pub url_changed: Cell<bool>,
    pub load_status_changed: Cell<bool>,
    pub new_frame_ready: Cell<bool>,
    pub crashes: Cell<usize>,
    pub console_messages: RefCell<Vec<(ConsoleLogLevel, String)>>,
    pub download_events: RefCell<Vec<(DownloadId, DownloadEvent)>>,
    pub handled_input_events: RefCell<HashSet<InputEventId>>,
    resource_interceptor: RefCell<Option<WebResourceInterceptor>>,
}

impl TestWebViewDelegate {
    /// Creates a new default delegate.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a delegate with a custom [`WebResourceLoad`] interceptor.
    pub fn with_resource_interceptor(interceptor: WebResourceInterceptor) -> Self {
        Self {
            resource_interceptor: RefCell::new(Some(interceptor)),
            ..Self::default()
        }
    }

    /// Resets transient navigation/frame flags prior to triggering a new navigation or paint.
    pub fn reset_flags(&self) {
        self.url_changed.set(false);
        self.load_status_changed.set(false);
        self.new_frame_ready.set(false);
    }
}

impl WebViewDelegate for TestWebViewDelegate {
    fn notify_url_changed(&self, _webview: WebView, _url: Url) {
        self.url_changed.set(true);
    }

    fn notify_new_frame_ready(&self, webview: WebView) {
        self.new_frame_ready.set(true);
        webview.paint();
    }

    fn notify_load_status_changed(&self, _webview: WebView, status: LoadStatus) {
        if matches!(status, LoadStatus::Complete | LoadStatus::Stopped) {
            self.load_status_changed.set(true);
        }
    }

    fn show_console_message(&self, _webview: WebView, level: ConsoleLogLevel, message: String) {
        self.console_messages.borrow_mut().push((level, message));
    }

    fn notify_crashed(&self, _webview: WebView, reason: String, backtrace: Option<String>) {
        self.crashes.set(self.crashes.get() + 1);
        eprintln!("[astralis-web-tests] WebView crashed: {reason}\n{backtrace:?}");
    }

    fn notify_download_event(&self, _webview: WebView, id: DownloadId, event: DownloadEvent) {
        self.download_events.borrow_mut().push((id, event));
    }

    fn notify_input_event_handled(
        &self,
        _webview: WebView,
        event_id: InputEventId,
        _result: InputEventResult,
    ) {
        self.handled_input_events.borrow_mut().insert(event_id);
    }

    fn load_web_resource(&self, webview: WebView, load: WebResourceLoad) {
        if let Some(interceptor) = self.resource_interceptor.borrow().as_ref() {
            interceptor(webview, load);
        }
    }
}

/// Options for creating a [`WebView`] via [`SpecHarness::open_webview`].
pub struct WebViewOptions {
    pub url: Url,
    pub private: bool,
    pub user_content_manager: Option<Rc<UserContentManager>>,
    pub delegate: Option<Rc<TestWebViewDelegate>>,
    pub clipboard_delegate: Option<Rc<dyn ClipboardDelegate>>,
    pub hidpi_scale_factor: Option<f32>,
}

impl WebViewOptions {
    /// Creates standard non-private options for `url`.
    pub fn new(url: Url) -> Self {
        Self {
            url,
            private: false,
            user_content_manager: None,
            delegate: None,
            clipboard_delegate: None,
            hidpi_scale_factor: None,
        }
    }

    /// Marks the [`WebView`] as private (incognito).
    pub fn private(mut self, private: bool) -> Self {
        self.private = private;
        self
    }

    /// Attaches a [`UserContentManager`] (for extension content scripts & stylesheets).
    pub fn user_content_manager(mut self, ucm: Rc<UserContentManager>) -> Self {
        self.user_content_manager = Some(ucm);
        self
    }

    /// Attaches a custom [`TestWebViewDelegate`].
    pub fn delegate(mut self, delegate: Rc<TestWebViewDelegate>) -> Self {
        self.delegate = Some(delegate);
        self
    }

    /// Attaches a custom [`ClipboardDelegate`] for deterministic headless clipboard testing.
    pub fn clipboard_delegate(mut self, clipboard_delegate: Rc<dyn ClipboardDelegate>) -> Self {
        self.clipboard_delegate = Some(clipboard_delegate);
        self
    }

    /// Sets the initial HiDPI device-pixel-ratio scale factor for the [`WebView`].
    pub fn hidpi_scale_factor(mut self, scale: f32) -> Self {
        self.hidpi_scale_factor = Some(scale);
        self
    }
}

/// Single-process headless Servo + multi-origin HTTP/WS test harness.
pub struct SpecHarness {
    servo: Servo,
    rendering_context: Rc<dyn RenderingContext>,
    server: TestServer,
    async_seq: AtomicU64,
}

impl SpecHarness {
    /// Boots a headless Servo instance with full modern web platform preferences
    /// and starts the in-process multi-origin HTTP + WebSocket test server.
    pub fn new() -> Self {
        Self::new_with_protocol_registry(ProtocolRegistry::default())
    }

    /// Boots a headless Servo instance with a custom [`ProtocolRegistry`]
    /// (used to register `chrome-extension://` in Astralis integration tests).
    pub fn new_with_protocol_registry(protocol_registry: ProtocolRegistry) -> Self {
        // Install aws-lc-rs as the process-wide rustls CryptoProvider before Servo starts.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let rendering_context = Rc::new(
            SoftwareRenderingContext::new(PhysicalSize {
                width: 800,
                height: 600,
            })
            .expect("Could not create headless SoftwareRenderingContext"),
        );
        assert!(
            rendering_context.make_current().is_ok(),
            "Failed to make SoftwareRenderingContext current"
        );

        let waker_flag = Arc::new(AtomicBool::new(false));
        let preferences = modern_web_preferences();

        let servo = ServoBuilder::default()
            .preferences(preferences)
            .event_loop_waker(Box::new(HarnessEventLoopWaker(waker_flag)))
            .protocol_registry(protocol_registry)
            .build();

        let server = TestServer::start();

        Self {
            servo,
            rendering_context,
            server,
            async_seq: AtomicU64::new(1),
        }
    }

    /// Returns a reference to the underlying [`Servo`] engine.
    pub fn servo(&self) -> &Servo {
        &self.servo
    }

    /// Returns a cloned handle to the software [`RenderingContext`].
    pub fn rendering_context(&self) -> Rc<dyn RenderingContext> {
        self.rendering_context.clone()
    }

    /// Returns the in-process multi-origin [`TestServer`].
    pub fn server(&self) -> &TestServer {
        &self.server
    }

    /// Spins the Servo event loop until `done()` returns `true` or `timeout` elapses.
    pub fn spin_until(
        &self,
        timeout: Duration,
        mut done: impl FnMut() -> bool,
    ) -> Result<(), String> {
        let start = Instant::now();
        while !done() {
            if start.elapsed() >= timeout {
                return Err(format!("Timed out after {:?}", timeout));
            }
            self.servo.spin_event_loop();
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    /// Spins the Servo event loop for a fixed duration.
    pub fn spin_for(&self, duration: Duration) {
        let start = Instant::now();
        while start.elapsed() < duration {
            self.servo.spin_event_loop();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Opens a [`WebView`] configured by `opts` and waits for its initial load to complete.
    pub fn open_webview(
        &self,
        opts: WebViewOptions,
    ) -> Result<(WebView, Rc<TestWebViewDelegate>), String> {
        self.open_webview_with_timeout(opts, DEFAULT_TIMEOUT)
    }

    /// Opens a [`WebView`] configured by `opts` and waits up to `timeout` for initial load completion.
    pub fn open_webview_with_timeout(
        &self,
        opts: WebViewOptions,
        timeout: Duration,
    ) -> Result<(WebView, Rc<TestWebViewDelegate>), String> {
        let delegate = opts
            .delegate
            .unwrap_or_else(|| Rc::new(TestWebViewDelegate::new()));
        let mut builder = WebViewBuilder::new(&self.servo, self.rendering_context.clone())
            .delegate(delegate.clone())
            .private(opts.private)
            .url(opts.url.clone());

        if let Some(ucm) = opts.user_content_manager {
            builder = builder.user_content_manager(ucm);
        }
        if let Some(clipboard) = opts.clipboard_delegate {
            builder = builder.clipboard_delegate(clipboard);
        }
        if let Some(scale) = opts.hidpi_scale_factor {
            builder = builder.hidpi_scale_factor(euclid::Scale::new(scale));
        }

        let webview = builder.build();
        self.wait_for_load_with_timeout(&webview, &delegate, timeout)?;
        Ok((webview, delegate))
    }

    /// Registers `html` on Origin A (`http://127.0.0.1:<port_a>/__inline/<n>`) and loads it
    /// in a fresh [`WebView`], giving the page a real Secure Context origin.
    pub fn load_html(&self, html: &str) -> Result<WebView, String> {
        let url = self.server.register_inline_html(html);
        self.load_url(url)
    }

    /// Registers `html` on Origin A and returns both the [`WebView`] and its [`TestWebViewDelegate`].
    pub fn load_html_with_delegate(
        &self,
        html: &str,
    ) -> Result<(WebView, Rc<TestWebViewDelegate>), String> {
        let url = self.server.register_inline_html(html);
        self.open_webview(WebViewOptions::new(url))
    }

    /// Loads `url` in a fresh standard [`WebView`] and waits until load completes.
    pub fn load_url(&self, url: Url) -> Result<WebView, String> {
        let (webview, _delegate) = self.open_webview(WebViewOptions::new(url))?;
        Ok(webview)
    }

    /// Loads `url` in a fresh [`WebView`] with optional private mode and [`UserContentManager`].
    pub fn load_url_with_options(&self, opts: WebViewOptions) -> Result<WebView, String> {
        let (webview, _delegate) = self.open_webview(opts)?;
        Ok(webview)
    }

    /// Navigates an existing [`WebView`] to `url` and waits until the new load completes.
    pub fn navigate(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
        url: Url,
    ) -> Result<(), String> {
        delegate.reset_flags();
        webview.load(url.clone());
        self.spin_until(DEFAULT_TIMEOUT, || {
            delegate.load_status_changed.get()
                && matches!(
                    webview.load_status(),
                    LoadStatus::Complete | LoadStatus::Stopped
                )
        })
        .map_err(|e| format!("Failed navigating to {url}: {e}"))?;
        if delegate.crashes.get() > 0 {
            return Err(format!("WebView crashed while navigating to {url}"));
        }
        Ok(())
    }

    /// Reloads an existing [`WebView`] and waits until the reload completes.
    pub fn reload(&self, webview: &WebView, delegate: &TestWebViewDelegate) -> Result<(), String> {
        delegate.reset_flags();
        webview.reload();
        self.spin_until(DEFAULT_TIMEOUT, || {
            delegate.load_status_changed.get()
                && matches!(
                    webview.load_status(),
                    LoadStatus::Complete | LoadStatus::Stopped
                )
        })
        .map_err(|e| format!("Failed reloading WebView: {e}"))?;
        Ok(())
    }

    /// Waits for a newly created [`WebView`] to reach `LoadStatus::Complete` or `Stopped`.
    pub fn wait_for_load(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
    ) -> Result<(), String> {
        self.wait_for_load_with_timeout(webview, delegate, DEFAULT_TIMEOUT)
    }

    /// Waits up to `timeout` for a [`WebView`] to reach `LoadStatus::Complete` or `Stopped`.
    pub fn wait_for_load_with_timeout(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
        timeout: Duration,
    ) -> Result<(), String> {
        self.spin_until(timeout, || {
            matches!(
                webview.load_status(),
                LoadStatus::Complete | LoadStatus::Stopped
            )
        })
        .map_err(|e| format!("Page load timed out (url={:?}): {e}", webview.url()))?;
        if delegate.crashes.get() > 0 {
            return Err(format!(
                "WebView crashed during load (url={:?})",
                webview.url()
            ));
        }
        Ok(())
    }

    /// Evaluates synchronous JavaScript inside `webview` and returns Servo's [`JSValue`].
    pub fn eval_js(&self, webview: &WebView, script: &str) -> Result<JSValue, String> {
        self.spin_until(DEFAULT_TIMEOUT, || {
            matches!(
                webview.load_status(),
                LoadStatus::Complete | LoadStatus::Stopped
            )
        })?;

        let saved_result = Rc::new(RefCell::new(None));
        let callback_result = saved_result.clone();
        webview.evaluate_javascript(script, move |result| {
            *callback_result.borrow_mut() = Some(result);
        });

        self.spin_until(DEFAULT_TIMEOUT, || saved_result.borrow().is_some())
            .map_err(|e| format!("eval_js timed out: {e}"))?;

        let outcome = saved_result
            .borrow_mut()
            .take()
            .expect("Callback must have populated JS evaluation result");
        outcome.map_err(|err| format!("JS evaluation error: {err:?}"))
    }

    /// Evaluates JavaScript that returns a JSON-serializable value and parses it as [`JsonValue`].
    pub fn eval_json(&self, webview: &WebView, expr_or_iife_body: &str) -> Result<JsonValue, String> {
        let wrapped = format!(
            "(() => {{\n\
               const __r = (() => {{\n\
                 {expr_or_iife_body}\n\
               }})();\n\
               return JSON.stringify(__r === undefined ? null : __r);\n\
             }})()"
        );
        match self.eval_js(webview, &wrapped)? {
            JSValue::String(s) => serde_json::from_str(&s)
                .map_err(|e| format!("Failed parsing JSON result `{s}`: {e}")),
            other => Err(format!("Expected JSON string from eval_json, got {other:?}")),
        }
    }

    /// Evaluates a JavaScript expression expecting a boolean result.
    pub fn eval_bool(&self, webview: &WebView, script: &str) -> Result<bool, String> {
        match self.eval_js(webview, script)? {
            JSValue::Boolean(b) => Ok(b),
            other => Err(format!("Expected JSValue::Boolean, got {other:?}")),
        }
    }

    /// Evaluates a JavaScript expression expecting a string result.
    pub fn eval_string(&self, webview: &WebView, script: &str) -> Result<String, String> {
        match self.eval_js(webview, script)? {
            JSValue::String(s) => Ok(s),
            other => Err(format!("Expected JSValue::String, got {other:?}")),
        }
    }

    /// Evaluates a JavaScript expression expecting a numeric result.
    pub fn eval_f64(&self, webview: &WebView, script: &str) -> Result<f64, String> {
        match self.eval_js(webview, script)? {
            JSValue::Number(n) => Ok(n),
            other => Err(format!("Expected JSValue::Number, got {other:?}")),
        }
    }

    /// Evaluates an async JavaScript function body (`async_fn_body` may use `await` and `return`),
    /// polling while pumping Servo's event loop until the Promise settles.
    pub fn eval_async_js(&self, webview: &WebView, async_fn_body: &str) -> Result<JSValue, String> {
        let id = self.async_seq.fetch_add(1, Ordering::Relaxed);
        let state_key = format!("__astralis_async_{id}");

        let launch_script = format!(
            "(() => {{\n\
               window[{key:?}] = {{ done: false, ok: false, val: undefined, err: null }};\n\
               (async () => {{\n\
                 try {{\n\
                   const __v = await (async () => {{\n\
                     {async_fn_body}\n\
                   }})();\n\
                   window[{key:?}] = {{ done: true, ok: true, val: __v, err: null }};\n\
                 }} catch (e) {{\n\
                   const msg = (e && typeof e === 'object')\n\
                     ? `${{e.name || 'Error'}}: ${{e.message || String(e)}}`\n\
                     : String(e);\n\
                   window[{key:?}] = {{ done: true, ok: false, val: undefined, err: msg }};\n\
                 }}\n\
               }})();\n\
               return true;\n\
             }})()",
            key = state_key
        );

        self.eval_js(webview, &launch_script)?;

        let poll_script = format!("Boolean(window[{state_key:?}] && window[{state_key:?}].done)");
        let start = Instant::now();
        loop {
            match self.eval_js(webview, &poll_script)? {
                JSValue::Boolean(true) => break,
                _ => {
                    if start.elapsed() >= DEFAULT_TIMEOUT {
                        let _ = self.eval_js(webview, &format!("delete window[{state_key:?}]"));
                        return Err(format!(
                            "eval_async_js timed out after {:?}",
                            DEFAULT_TIMEOUT
                        ));
                    }
                    self.spin_for(Duration::from_millis(8));
                },
            }
        }

        let ok = matches!(
            self.eval_js(webview, &format!("Boolean(window[{state_key:?}].ok)"))?,
            JSValue::Boolean(true)
        );
        let result = if ok {
            self.eval_js(webview, &format!("window[{state_key:?}].val"))
        } else {
            let err_val = self.eval_js(webview, &format!("String(window[{state_key:?}].err)"))?;
            let err_msg = match err_val {
                JSValue::String(s) => s,
                other => format!("{other:?}"),
            };
            Err(format!("Async JS rejected: {err_msg}"))
        };
        let _ = self.eval_js(webview, &format!("delete window[{state_key:?}]"));
        result
    }

    /// Evaluates an async JavaScript function body whose return value is JSON-serialized
    /// inside JS and parsed into [`JsonValue`].
    pub fn eval_async_json(
        &self,
        webview: &WebView,
        async_fn_body: &str,
    ) -> Result<JsonValue, String> {
        let wrapped = format!(
            "const __res = await (async () => {{\n\
               {async_fn_body}\n\
             }})();\n\
             return JSON.stringify(__res === undefined ? null : __res);"
        );
        match self.eval_async_js(webview, &wrapped)? {
            JSValue::String(s) => serde_json::from_str(&s)
                .map_err(|e| format!("Failed parsing async JSON result `{s}`: {e}")),
            other => Err(format!(
                "Expected JSON string from eval_async_json, got {other:?}"
            )),
        }
    }

    /// Triggers a paint / frame update and waits until Servo delivers a fresh frame.
    pub fn wait_for_frame(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
    ) -> Result<(), String> {
        self.wait_for_load(webview, delegate)?;
        delegate.new_frame_ready.set(false);
        let _ = self.eval_js(
            webview,
            "requestAnimationFrame(() => { \
               if (document.documentElement) { \
                 document.documentElement.dataset.__astralisFrame = String(performance.now()); \
               } \
             });",
        );
        // Either a new frame notification arrives or taking a screenshot synchronizes the scene.
        let _ = self.spin_until(Duration::from_secs(3), || delegate.new_frame_ready.get());
        let _ = self.take_screenshot(webview)?;
        Ok(())
    }

    /// Captures a full-viewport RGBA screenshot of `webview`.
    pub fn take_screenshot(&self, webview: &WebView) -> Result<RgbaImage, String> {
        let saved = Rc::new(RefCell::new(None));
        let cb_saved = saved.clone();
        webview.take_screenshot(None, move |result| {
            *cb_saved.borrow_mut() = Some(result);
        });
        self.spin_until(DEFAULT_TIMEOUT, || saved.borrow().is_some())
            .map_err(|e| format!("take_screenshot timed out: {e}"))?;
        let outcome = saved.borrow_mut().take().expect("Screenshot callback fired");
        outcome.map_err(|e| format!("Screenshot failed: {e:?}"))
    }

    /// Dispatches a real Servo [`InputEvent`] and spins until `notify_input_event_handled` fires.
    pub fn send_input_event(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
        event: InputEvent,
    ) -> Result<(), String> {
        let event_id = webview.notify_input_event(event);
        self.spin_until(Duration::from_secs(5), || {
            delegate.handled_input_events.borrow().contains(&event_id)
        })
        .map_err(|e| format!("InputEvent {event_id:?} was not handled: {e}"))?;
        delegate.handled_input_events.borrow_mut().remove(&event_id);
        Ok(())
    }

    /// Sends a real primary mouse click (`MouseMove` + `Down` + `Up`) at device/CSS coordinates `(x, y)`.
    pub fn click_at(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
        x: f32,
        y: f32,
    ) -> Result<(), String> {
        let point = DevicePoint::new(x, y).into();
        self.send_input_event(
            webview,
            delegate,
            InputEvent::MouseMove(MouseMoveEvent::new(point)),
        )?;
        self.send_input_event(
            webview,
            delegate,
            InputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Down,
                MouseButton::Primary,
                point,
            )),
        )?;
        self.send_input_event(
            webview,
            delegate,
            InputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Up,
                MouseButton::Primary,
                point,
            )),
        )
    }

    /// Types `text` character-by-character using real Servo [`KeyboardEvent`] keydown/keyup pairs.
    pub fn type_text(
        &self,
        webview: &WebView,
        delegate: &TestWebViewDelegate,
        text: &str,
    ) -> Result<(), String> {
        for ch in text.chars() {
            let s = ch.to_string();
            self.send_input_event(
                webview,
                delegate,
                InputEvent::Keyboard(KeyboardEvent::from_state_and_key(
                    KeyState::Down,
                    Key::Character(s.clone()),
                )),
            )?;
            self.send_input_event(
                webview,
                delegate,
                InputEvent::Keyboard(KeyboardEvent::from_state_and_key(
                    KeyState::Up,
                    Key::Character(s),
                )),
            )?;
        }
        Ok(())
    }
}

impl Default for SpecHarness {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds Servo [`Preferences`] with all modern web specifications enabled and localhost proxies cleared.
pub fn modern_web_preferences() -> Preferences {
    Preferences {
        dom_indexeddb_enabled: true,
        dom_intersection_observer_enabled: true,
        dom_serviceworker_enabled: true,
        dom_webgpu_enabled: true,
        dom_webgl2_enabled: true,
        dom_crypto_subtle_enabled: true,
        dom_adoptedstylesheet_enabled: true,
        dom_visual_viewport_enabled: true,
        dom_offscreen_canvas_enabled: true,
        dom_permissions_enabled: true,
        dom_storage_manager_api_enabled: true,
        dom_fontface_enabled: true,
        dom_web_animations_enabled: true,
        dom_geolocation_enabled: true,
        dom_notification_enabled: true,
        dom_wakelock_enabled: true,
        dom_sanitizer_enabled: true,
        dom_entries_api_enabled: true,
        dom_exec_command_enabled: true,
        dom_navigator_protocol_handlers_enabled: true,
        dom_async_clipboard_enabled: true,
        dom_webrtc_enabled: true,
        dom_webrtc_transceiver_enabled: true,
        dom_encrypted_media_enabled: true,
        dom_media_capabilities_enabled: true,
        privacy_global_privacy_control_enabled: true,
        privacy_do_not_track_enabled: false,
        dom_popup_blocker_enabled: true,
        webgl_mask_debug_renderer_info: false,
        viewport_meta_enabled: true,
        layout_css_aspect_ratio_enabled: true,
        layout_css_backdrop_filter_enabled: true,
        layout_css_columns_enabled: true,
        layout_css_container_queries_enabled: true,
        layout_css_ellipse_corners_enabled: true,
        layout_css_font_variations_enabled: true,
        layout_css_writing_mode_enabled: true,
        layout_css_webkit_text_fill_color_enabled: true,
        network_http_proxy_uri: String::new(),
        network_https_proxy_uri: String::new(),
        ..Preferences::default()
    }
}

/// Asserts that two `f64` values are within `tolerance` of each other.
pub fn assert_approx_eq(actual: f64, expected: f64, tolerance: f64, label: &str) -> Result<(), String> {
    if (actual - expected).abs() <= tolerance {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected {expected} (±{tolerance}), got {actual}"
        ))
    }
}

/// Structured per-domain spec suite runner that prints clear per-spec PASS/FAIL lines
/// and asserts 100% pass upon [`SpecSuiteRunner::finish`].
pub struct SpecSuiteRunner {
    suite_name: String,
    passed: usize,
    failed: Vec<(String, String)>,
}

impl SpecSuiteRunner {
    /// Creates a new suite runner for a specification domain.
    pub fn new(suite_name: impl Into<String>) -> Self {
        let suite_name = suite_name.into();
        eprintln!("\n=== Astralis Web-Spec Suite: {suite_name} ===");
        Self {
            suite_name,
            passed: 0,
            failed: Vec::new(),
        }
    }

    /// Executes a single spec test case, catching both `Err` returns and panics so
    /// every spec in the domain runs and reports cleanly.
    pub fn run(&mut self, case_name: &str, f: impl FnOnce() -> Result<(), String>) {
        let start = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(f));
        let elapsed_ms = start.elapsed().as_millis();
        match outcome {
            Ok(Ok(())) => {
                self.passed += 1;
                eprintln!("[PASS] {}::{} ({elapsed_ms} ms)", self.suite_name, case_name);
            },
            Ok(Err(err)) => {
                eprintln!(
                    "[FAIL] {}::{} ({elapsed_ms} ms): {err}",
                    self.suite_name, case_name
                );
                self.failed.push((case_name.to_string(), err));
            },
            Err(panic_payload) => {
                let msg = if let Some(s) = panic_payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = panic_payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "panic with non-string payload".to_string()
                };
                eprintln!(
                    "[FAIL] {}::{} ({elapsed_ms} ms): PANIC: {msg}",
                    self.suite_name, case_name
                );
                self.failed.push((case_name.to_string(), format!("PANIC: {msg}")));
            },
        }
    }

    /// Prints the suite summary and panics if any spec case failed.
    pub fn finish(self) {
        let total = self.passed + self.failed.len();
        eprintln!(
            "=== Summary [{}]: {}/{} passed, {} failed ===",
            self.suite_name,
            self.passed,
            total,
            self.failed.len()
        );
        if !self.failed.is_empty() {
            let details: Vec<String> = self
                .failed
                .iter()
                .map(|(name, err)| format!("  - {}::{name}: {err}", self.suite_name))
                .collect();
            panic!(
                "Web-Spec Suite `{}` had {} failure(s):\n{}",
                self.suite_name,
                self.failed.len(),
                details.join("\n")
            );
        }
    }
}
