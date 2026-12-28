//! Headless Servo browser runner using [`SoftwareRenderingContext`] and a Condvar waker.
//!
//! Runs without X11, Wayland, macOS AppKit, Win32, or GPU hardware — powering CLI
//! `--headless` (`--dump-dom`, `--screenshot`, `--exit`, `--webdriver <PORT>`) as well as
//! reusable integration testing via [`HeadlessSession`].

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use dpi::PhysicalSize;
use image::{DynamicImage, ImageFormat, RgbaImage};
use log::info;
use servo::{
    EventLoopWaker, JSValue, LoadStatus, RenderingContext, SoftwareRenderingContext, WebView,
};
use url::Url;

use crate::cli::CliArgs;
use crate::engine::{BrowserEngine, make_screen_geometry};
use crate::profile::BrowserProfile;
use crate::webdriver::{VirtualWindowHost, WebDriverController};

/// Default timeout for headless page loading and DOM/screenshot capture.
pub const DEFAULT_HEADLESS_TIMEOUT: Duration = Duration::from_secs(30);

/// Thread-safe condition-variable [`EventLoopWaker`] for headless event loops.
#[derive(Clone, Default)]
pub struct HeadlessWaker {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl HeadlessWaker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Waits up to `max_wait` until woken by Servo or WebDriver.
    pub fn wait_timeout(&self, max_wait: Duration) {
        let (lock, cvar) = &*self.state;
        let mut woken = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !*woken {
            let (guard, _) = cvar
                .wait_timeout(woken, max_wait)
                .unwrap_or_else(|e| e.into_inner());
            woken = guard;
        }
        *woken = false;
    }
}

impl EventLoopWaker for HeadlessWaker {
    fn clone_box(&self) -> Box<dyn EventLoopWaker> {
        Box::new(self.clone())
    }

    fn wake(&self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut woken) = lock.lock() {
            *woken = true;
            cvar.notify_all();
        }
    }
}

/// High-level headless browser session backed by real Servo [`SoftwareRenderingContext`].
pub struct HeadlessSession {
    engine: Rc<BrowserEngine>,
    waker: HeadlessWaker,
    rendering_context: Rc<SoftwareRenderingContext>,
    webdriver: WebDriverController,
    window_host: VirtualWindowHost,
}

impl HeadlessSession {
    /// Creates a new headless session using [`BrowserProfile::from_cli`].
    pub fn new(cli: &CliArgs) -> Result<Self> {
        let profile = BrowserProfile::from_cli(cli)?;
        Self::with_profile(cli, profile)
    }

    /// Creates a new headless session using an explicit [`BrowserProfile`].
    pub fn with_profile(cli: &CliArgs, profile: Arc<BrowserProfile>) -> Result<Self> {
        let (width, height) = cli.window_dimensions()?;
        let rendering_context = Rc::new(
            SoftwareRenderingContext::new(PhysicalSize::new(width, height))
                .map_err(|err| anyhow!("failed to create SoftwareRenderingContext: {err:?}"))?,
        );
        let waker = HeadlessWaker::new();
        let engine = BrowserEngine::new(
            cli,
            profile,
            waker.clone_box(),
            rendering_context.clone(),
            true,
        )?;
        engine.update_screen_geometry(
            make_screen_geometry(width, height),
            euclid::Scale::new(1.0),
        );

        let webdriver = match cli.webdriver {
            Some(port) => WebDriverController::start(
                port,
                waker.clone_box(),
                engine.default_preferences.clone(),
            ),
            None => WebDriverController::disabled(),
        };

        let window_host = VirtualWindowHost::new(width, height);

        Ok(Self {
            engine,
            waker,
            rendering_context,
            webdriver,
            window_host,
        })
    }

    /// Returns the underlying [`BrowserEngine`].
    pub fn engine(&self) -> &Rc<BrowserEngine> {
        &self.engine
    }

    /// Returns the active [`BrowserProfile`].
    pub fn profile(&self) -> &Arc<BrowserProfile> {
        &self.engine.profile
    }

    /// Returns the [`SoftwareRenderingContext`].
    pub fn rendering_context(&self) -> &Rc<SoftwareRenderingContext> {
        &self.rendering_context
    }

    /// Creates a new headless tab (`WebView`) loading `url`.
    pub fn create_tab(&self, url: Url, is_private: bool) -> WebView {
        self.engine
            .create_tab_with_context(url, is_private, self.rendering_context.clone())
    }

    /// Returns the currently active [`WebView`], if any.
    pub fn active_webview(&self) -> Option<WebView> {
        self.engine.active_webview()
    }

    /// Pumps pending WebDriver commands and a single Servo event-loop tick.
    pub fn spin_once(&mut self) {
        self.webdriver
            .poll_messages(&self.engine, &mut self.window_host);
        self.engine.spin_event_loop();
        if self.engine.take_needs_repaint()
            && let Some(wv) = self.engine.active_webview()
        {
            wv.paint();
            self.rendering_context.present();
        }
    }

    /// Spins until `webview` reaches [`LoadStatus::Complete`] or `timeout` elapses.
    pub fn wait_until_loaded(&mut self, webview: &WebView, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        // Spin briefly so Servo registers the navigation before inspecting status.
        for _ in 0..4 {
            self.spin_once();
            self.waker.wait_timeout(Duration::from_millis(5));
        }
        while Instant::now() < deadline {
            self.spin_once();
            if webview.load_status() == LoadStatus::Complete {
                // Give layout/script one extra pump to settle.
                self.spin_once();
                return Ok(());
            }
            self.waker.wait_timeout(Duration::from_millis(10));
        }
        bail!(
            "timed out after {:?} waiting for '{}' to finish loading (status: {:?})",
            timeout,
            webview
                .url()
                .map(|u| u.to_string())
                .unwrap_or_else(|| "<none>".to_string()),
            webview.load_status()
        )
    }

    /// Evaluates JavaScript in `webview`, pumping the event loop until the result arrives.
    pub fn eval_js(
        &mut self,
        webview: &WebView,
        script: &str,
        timeout: Duration,
    ) -> Result<JSValue> {
        let slot: Rc<RefCell<Option<std::result::Result<JSValue, servo::JavaScriptEvaluationError>>>> =
            Rc::new(RefCell::new(None));
        let slot_cb = Rc::clone(&slot);
        let waker_cb = self.waker.clone();

        webview.evaluate_javascript(script, move |result| {
            *slot_cb.borrow_mut() = Some(result);
            waker_cb.wake();
        });

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.spin_once();
            if let Some(res) = slot.borrow_mut().take() {
                return res.map_err(|err| anyhow!("JavaScript evaluation error: {err:?}"));
            }
            self.waker.wait_timeout(Duration::from_millis(5));
        }

        bail!("timed out after {:?} evaluating JavaScript", timeout)
    }

    /// Extracts the serialized `document.documentElement.outerHTML` from `webview`.
    pub fn dump_dom(&mut self, webview: &WebView, timeout: Duration) -> Result<String> {
        let val = self.eval_js(
            webview,
            "document.documentElement ? document.documentElement.outerHTML : ''",
            timeout,
        )?;
        match val {
            JSValue::String(html) => Ok(html),
            other => Ok(format!("{other:?}")),
        }
    }

    /// Captures a rendered [`RgbaImage`] screenshot from `webview`.
    pub fn take_screenshot(&mut self, webview: &WebView, timeout: Duration) -> Result<RgbaImage> {
        let slot: Rc<RefCell<Option<std::result::Result<RgbaImage, servo::ScreenshotCaptureError>>>> =
            Rc::new(RefCell::new(None));
        let slot_cb = Rc::clone(&slot);
        let waker_cb = self.waker.clone();

        webview.take_screenshot(None, move |result| {
            *slot_cb.borrow_mut() = Some(result);
            waker_cb.wake();
        });

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.spin_once();
            if let Some(res) = slot.borrow_mut().take() {
                return res.map_err(|err| anyhow!("screenshot capture failed: {err:?}"));
            }
            self.waker.wait_timeout(Duration::from_millis(10));
        }

        bail!("timed out after {:?} capturing screenshot", timeout)
    }

    /// Runs the headless event loop until WebDriver sends `Shutdown` or exit is requested.
    pub fn run_webdriver_loop(&mut self) -> Result<()> {
        info!(
            "Running headless WebDriver event loop on port {:?}",
            self.webdriver.port()
        );
        while !self.engine.is_exit_requested() {
            self.spin_once();
            self.waker.wait_timeout(Duration::from_millis(10));
        }
        Ok(())
    }

    /// Shuts down the headless session cleanly, persisting encrypted profile stores.
    pub fn shutdown(&self) {
        self.engine.shutdown();
    }
}

/// Runs Astralis in `--headless` CLI mode (`--dump-dom`, `--screenshot`, `--exit`, `--webdriver`).
pub fn run_headless_cli(cli: CliArgs) -> Result<()> {
    let mut session = HeadlessSession::new(&cli)?;

    let initial_url = resolve_initial_url(&cli);
    let webview = session.create_tab(initial_url, cli.incognito);

    if cli.webdriver.is_some() {
        let res = session.run_webdriver_loop();
        session.shutdown();
        return res;
    }

    session.wait_until_loaded(&webview, DEFAULT_HEADLESS_TIMEOUT)?;

    if cli.dump_dom {
        let html = session.dump_dom(&webview, DEFAULT_HEADLESS_TIMEOUT)?;
        println!("{html}");
    }

    if let Some(screenshot_path) = cli.effective_screenshot_path() {
        let image = session.take_screenshot(&webview, DEFAULT_HEADLESS_TIMEOUT)?;
        save_screenshot_png(&image, screenshot_path)?;
        info!("Saved screenshot to '{}'", screenshot_path.display());
    }

    session.shutdown();
    Ok(())
}

/// Resolves the initial URL from [`CliArgs`], falling back to `astralis://incognito` or
/// `astralis://newtab` (or `about:blank` for WebDriver sessions without an explicit URL).
pub fn resolve_initial_url(cli: &CliArgs) -> Url {
    if let Some(raw) = cli.url.as_deref()
        && let Some(url) = crate::resolve_omnibox_input(raw, crate::DEFAULT_SEARCH_TEMPLATE)
    {
        return url;
    }
    if cli.webdriver.is_some() {
        return Url::parse("about:blank").expect("valid about:blank URL");
    }
    if cli.incognito {
        Url::parse("astralis://incognito").expect("valid incognito URL")
    } else {
        Url::parse("astralis://newtab").expect("valid newtab URL")
    }
}

fn save_screenshot_png(image: &RgbaImage, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let format = ImageFormat::from_path(path).unwrap_or(ImageFormat::Png);
    DynamicImage::ImageRgba8(image.clone())
        .save_with_format(path, format)
        .with_context(|| format!("failed to save screenshot to '{}'", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_session_loads_html_and_dumps_dom() {
        let cli = CliArgs {
            headless: true,
            temporary_storage: true,
            window_size: Some("640x480".to_string()),
            ..Default::default()
        };

        let mut session = HeadlessSession::new(&cli).expect("headless session should boot");
        let url = Url::parse("data:text/html,<!doctype html><html><head><title>Smoke</title></head><body><h1 id=\"t\">Hello Astralis</h1></body></html>")
            .unwrap();
        let wv = session.create_tab(url, false);
        session
            .wait_until_loaded(&wv, Duration::from_secs(20))
            .expect("data URL should load");

        let dom = session
            .dump_dom(&wv, Duration::from_secs(10))
            .expect("dump_dom should succeed");
        assert!(dom.contains("Hello Astralis"), "unexpected DOM: {dom}");

        let val = session
            .eval_js(&wv, "document.getElementById('t').textContent", Duration::from_secs(10))
            .expect("JS eval should succeed");
        assert_eq!(val, JSValue::String("Hello Astralis".to_string()));

        // Exercise DevTools capture shim, DOM tree, Box Model, Inline Style editor,
        // Console REPL, Find-in-Page, Storage, Performance, Micro-Benchmark, and View Source
        // end-to-end against real Servo + SpiderMonkey.
        use crate::ui::devtools::*;

        session
            .eval_js(&wv, devtools_capture_shim_script(), Duration::from_secs(10))
            .expect("devtools shim should install cleanly");
        session
            .eval_js(
                &wv,
                "console.log('devtools-hello'); console.warn('devtools-warn');",
                Duration::from_secs(10),
            )
            .expect("console logging should succeed");

        let poll_val = session
            .eval_js(&wv, &build_poll_runtime_script(), Duration::from_secs(10))
            .expect("runtime poll should succeed");
        let JSValue::String(poll_json) = poll_val else {
            panic!("expected JSON string from runtime poll");
        };
        let polled = parse_runtime_poll_json(&poll_json).expect("valid runtime poll JSON");
        assert!(
            polled.logs.iter().any(|l| l.level == "log" && l.text.contains("devtools-hello")),
            "expected captured console.log, got: {:?}",
            polled.logs
        );
        assert!(
            polled.logs.iter().any(|l| l.level == "warn" && l.text.contains("devtools-warn")),
            "expected captured console.warn, got: {:?}",
            polled.logs
        );

        // DOM Tree & Element Inspection + Live Inline Style Editor
        let dom_val = session
            .eval_js(&wv, &build_dom_tree_script(8, 200), Duration::from_secs(10))
            .expect("DOM tree eval should succeed");
        let JSValue::String(dom_json) = dom_val else {
            panic!("expected JSON string from DOM tree");
        };
        let tree = parse_dom_tree_json(&dom_json).expect("valid DOM tree JSON");
        assert_eq!(tree.tag, "html");

        // Locate <h1 id="t"> path dynamically from the live DOM tree.
        fn find_id_path(node: &DomNodeSnapshot, id: &str) -> Option<String> {
            if node.id == id {
                return Some(node.path.clone());
            }
            node.children.iter().find_map(|c| find_id_path(c, id))
        }
        let h1_path = find_id_path(&tree, "t").expect("DOM tree should contain #t");

        session
            .eval_js(
                &wv,
                &build_apply_inline_style_script(&h1_path, "padding-left", "14px"),
                Duration::from_secs(10),
            )
            .expect("apply inline style should succeed");

        let insp_val = session
            .eval_js(&wv, &build_inspect_element_script(&h1_path, true), Duration::from_secs(10))
            .expect("inspect element should succeed");
        let JSValue::String(insp_json) = insp_val else {
            panic!("expected JSON string from inspect element");
        };
        let inspected = parse_element_inspection_json(&insp_json).expect("valid inspection JSON");
        assert_eq!(inspected.tag, "h1");
        assert_eq!(inspected.id, "t");
        assert!((inspected.box_model.padding.left - 14.0).abs() < 0.5);
        assert!(!inspected.computed_styles.is_empty());

        // Interactive JS REPL evaluation
        let repl_val = session
            .eval_js(&wv, &build_repl_eval_script("21 * 2"), Duration::from_secs(10))
            .expect("REPL eval should succeed");
        let JSValue::String(repl_json) = repl_val else {
            panic!("expected JSON string from REPL");
        };
        let repl = parse_repl_eval_json(&repl_json).expect("valid REPL JSON");
        assert!(repl.ok);
        assert_eq!(repl.value, "42");
        assert_eq!(repl.value_type, "number");

        // Find-in-Page highlight, step, and clean clear
        let find_val = session
            .eval_js(&wv, &build_find_in_page_script("Astralis", false), Duration::from_secs(10))
            .expect("find-in-page should succeed");
        let found = parse_find_result(&find_val).expect("valid find result");
        assert_eq!(found, FindMatchResult { total: 1, current: 1 });
        let step_val = session
            .eval_js(&wv, &build_find_step_script(1), Duration::from_secs(10))
            .expect("find step should succeed");
        assert_eq!(parse_find_result(&step_val), Some(FindMatchResult { total: 1, current: 1 }));
        session
            .eval_js(&wv, &build_find_clear_script(), Duration::from_secs(10))
            .expect("find clear should succeed");
        let remaining_marks = session
            .eval_js(
                &wv,
                "document.querySelectorAll('mark[data-astralis-find]').length",
                Duration::from_secs(10),
            )
            .expect("mark count check should succeed");
        assert_eq!(remaining_marks, JSValue::Number(0.0));

        // Storage, Performance, Micro-Benchmark, and View Source
        let st_val = session
            .eval_js(&wv, &build_storage_snapshot_script(), Duration::from_secs(10))
            .expect("storage snapshot should succeed");
        let JSValue::String(st_json) = st_val else {
            panic!("expected storage JSON string");
        };
        let storage = parse_storage_snapshot_json(&st_json).expect("valid storage JSON");
        assert_eq!(storage.document.title, "Smoke");

        let perf_val = session
            .eval_js(&wv, &build_performance_snapshot_script(), Duration::from_secs(10))
            .expect("performance snapshot should succeed");
        let JSValue::String(perf_json) = perf_val else {
            panic!("expected performance JSON string");
        };
        let perf = parse_performance_snapshot_json(&perf_json).expect("valid performance JSON");
        assert!(perf.element_count >= 4);

        let bench_val = session
            .eval_js(&wv, &build_micro_benchmark_script(), Duration::from_secs(10))
            .expect("micro-benchmark should succeed");
        let JSValue::String(bench_json) = bench_val else {
            panic!("expected micro-benchmark JSON string");
        };
        let bench = parse_micro_benchmark_json(&bench_json).expect("valid micro-benchmark JSON");
        assert_eq!(bench.nodes_tested, 250);

        let src_val = session
            .eval_js(&wv, &build_page_source_script(), Duration::from_secs(10))
            .expect("view source script should succeed");
        let (_, src_html) = parse_page_source_result(&src_val).expect("valid page source JSON");
        assert!(src_html.contains("Hello Astralis"));

        session.shutdown();
    }
}
