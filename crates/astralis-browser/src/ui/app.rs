//! Cross-platform `winit 0.30` desktop application shell for Astralis.
//!
//! Owns the native window, Servo `WindowRenderingContext` / `OffscreenRenderingContext`,
//! `EguiGlow` chrome surface, [`BrowserEngine`], and optional [`WebDriverController`].

use std::cell::{Cell, RefCell};
use std::process::Command;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use egui::{ClippedPrimitive, ViewportInfo, ViewportOutput};
use egui_glow::EguiGlow;
use euclid::{Point2D, Scale, Size2D};
use log::{error, info, warn};
use raw_window_handle::{HasDisplayHandle, HasWindowHandle};
use servo::{
    Cursor, DeviceIndependentIntRect, DeviceIndependentPixel, DeviceIntPoint, DeviceIntRect,
    DeviceIntSize, DevicePixel, DevicePoint, EmbedderControlId, EventLoopWaker, ImeEvent,
    InputEvent, NamedCursor, OffscreenRenderingContext, RefreshDriver, RenderingContext,
    ScreenGeometry, Theme as ServoTheme, WebViewId, WindowRenderingContext,
    convert_rect_to_css_pixel,
};
use url::Url;
use winit::application::ApplicationHandler;
use winit::event::{ElementState, Ime, MouseButton, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key as WinitKey, ModifiersState, NamedKey};
use winit::window::{CursorIcon, Fullscreen, Window, WindowId};

use crate::cli::CliArgs;
use crate::engine::{BrowserEngine, PendingClipboardOp};
use crate::headless::resolve_initial_url;
use crate::profile::BrowserProfile;
use crate::ui::chrome::{BrowserChrome, ChromeWindowActions, DrawerTab};
use crate::ui::file_dialog::{FileDialogResult, spawn_file_dialog};
use crate::ui::input::{
    BrowserShortcut, keyboard_event_from_winit, match_browser_shortcut,
    mouse_button_event_from_winit, mouse_left_viewport_event, mouse_move_event,
    touch_event_from_winit, wheel_event_from_winit,
};
use crate::webdriver::{WebDriverController, WebDriverWindowHost};

/// Default monitor refresh rate when `winit` cannot query the display (60 Hz).
const DEFAULT_REFRESH_RATE_MILLIHERTZ: u32 = 60_000;
/// Lower clamp for detected display refresh rates (30 Hz).
const MIN_REFRESH_RATE_MILLIHERTZ: u32 = 30_000;
/// Upper clamp for detected display refresh rates (240 Hz).
const MAX_REFRESH_RATE_MILLIHERTZ: u32 = 240_000;

fn clamp_refresh_rate_millihertz(millihertz: u32) -> u32 {
    millihertz.clamp(MIN_REFRESH_RATE_MILLIHERTZ, MAX_REFRESH_RATE_MILLIHERTZ)
}

fn frame_duration_from_millihertz(millihertz: u32) -> Duration {
    let clamped = clamp_refresh_rate_millihertz(millihertz) as u64;
    Duration::from_nanos((1_000_000_000_000u64 + clamped / 2) / clamped)
}

/// Display-refresh-rate-aware, VSync-synced [`RefreshDriver`] for headed desktop windows.
///
/// Paces Servo animations to the monitor's actual refresh rate (clamped to `30..=240 Hz`,
/// defaulting to `60 Hz`) and synchronizes with `WindowRenderingContext::present()` completion:
/// - When `present()` blocks on hardware VSync (`eglSwapBuffers` / GLX / WGL / Metal), frames lock
///   directly to scanout completion without timer/swapchain beat jitter or double paints.
/// - When `present()` is non-blocking (triple-buffered/async swap or software GL), frames advance
///   on a phase-locked monitor-Hz grid scheduled via `winit`'s `ControlFlow::WaitUntil`.
struct DisplayRefreshDriver {
    refresh_rate_millihertz: Cell<u32>,
    frame_duration: Cell<Duration>,
    monitor_rate_detected: Cell<bool>,
    pending_callbacks: RefCell<Vec<Box<dyn Fn() + Send + 'static>>>,
    last_frame_start: Cell<Option<Instant>>,
    next_frame_deadline: Cell<Option<Instant>>,
}

impl DisplayRefreshDriver {
    fn new(initial_millihertz: Option<u32>) -> Self {
        let clamped = clamp_refresh_rate_millihertz(
            initial_millihertz.unwrap_or(DEFAULT_REFRESH_RATE_MILLIHERTZ),
        );
        Self {
            refresh_rate_millihertz: Cell::new(clamped),
            frame_duration: Cell::new(frame_duration_from_millihertz(clamped)),
            monitor_rate_detected: Cell::new(initial_millihertz.is_some()),
            pending_callbacks: RefCell::new(Vec::new()),
            last_frame_start: Cell::new(None),
            next_frame_deadline: Cell::new(None),
        }
    }

    fn has_detected_monitor_rate(&self) -> bool {
        self.monitor_rate_detected.get()
    }

    fn refresh_rate_millihertz(&self) -> u32 {
        self.refresh_rate_millihertz.get()
    }

    fn frame_duration(&self) -> Duration {
        self.frame_duration.get()
    }

    fn update_refresh_rate_millihertz(&self, millihertz: u32) -> bool {
        let clamped = clamp_refresh_rate_millihertz(millihertz);
        self.monitor_rate_detected.set(true);
        if clamped == self.refresh_rate_millihertz.get() {
            return false;
        }
        let period = frame_duration_from_millihertz(clamped);
        self.refresh_rate_millihertz.set(clamped);
        self.frame_duration.set(period);
        self.last_frame_start.set(None);
        if let Some(deadline) = self.next_frame_deadline.get() {
            let capped = Instant::now() + period;
            if deadline > capped {
                self.next_frame_deadline.set(Some(capped));
            }
        }
        true
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.next_frame_deadline.get()
    }

    fn compute_next_deadline(&self, now: Instant, period: Duration) -> Instant {
        let jitter_tolerance = period / 4;
        match self.last_frame_start.get() {
            Some(prev) if now.saturating_duration_since(prev) <= jitter_tolerance => {
                let candidate = prev + period;
                if candidate > now {
                    candidate
                } else {
                    now + period
                }
            }
            _ => now + period,
        }
    }

    fn fire_pending_callbacks(&self, anchor: Instant) -> bool {
        let callbacks: Vec<_> = self.pending_callbacks.borrow_mut().drain(..).collect();
        self.next_frame_deadline.set(None);
        if callbacks.is_empty() {
            return false;
        }
        self.last_frame_start.set(Some(anchor));
        for callback in callbacks {
            callback();
        }
        true
    }

    fn fire_if_due(&self, now: Instant) -> bool {
        let Some(deadline) = self.next_frame_deadline.get() else {
            return false;
        };
        if now < deadline {
            return false;
        }
        let period = self.frame_duration.get();
        let anchor = if now.saturating_duration_since(deadline) < period {
            deadline
        } else {
            now
        };
        self.fire_pending_callbacks(anchor)
    }

    fn on_frame_presented(&self, present_start: Instant, present_end: Instant) -> bool {
        let Some(deadline) = self.next_frame_deadline.get() else {
            return false;
        };
        if present_end >= deadline {
            return self.fire_pending_callbacks(present_end);
        }
        let period = self.frame_duration.get();
        let present_elapsed = present_end.saturating_duration_since(present_start);
        let min_vsync_block = Duration::from_millis(2).min(period / 4);
        let vsync_window = Duration::from_millis(1).min(period / 10);
        if present_elapsed >= min_vsync_block
            && (self.last_frame_start.get().is_none()
                || deadline.saturating_duration_since(present_end) <= vsync_window)
        {
            return self.fire_pending_callbacks(present_end);
        }
        false
    }
}

impl RefreshDriver for DisplayRefreshDriver {
    fn observe_next_frame(&self, start_frame_callback: Box<dyn Fn() + Send + 'static>) {
        let mut callbacks = self.pending_callbacks.borrow_mut();
        let was_empty = callbacks.is_empty();
        callbacks.push(start_frame_callback);
        drop(callbacks);

        if was_empty {
            let now = Instant::now();
            let period = self.frame_duration.get();
            let deadline = self.compute_next_deadline(now, period);
            self.next_frame_deadline.set(Some(deadline));
        }
    }
}

/// Custom user events injected into the `winit` event loop.
#[derive(Debug, Clone)]
pub enum AstralisEvent {
    Wake,
    FileDialogCompleted(FileDialogResult),
}

#[derive(Clone)]
struct WinitEventLoopWaker {
    proxy: Arc<Mutex<EventLoopProxy<AstralisEvent>>>,
}

impl WinitEventLoopWaker {
    fn new(proxy: EventLoopProxy<AstralisEvent>) -> Self {
        Self {
            proxy: Arc::new(Mutex::new(proxy)),
        }
    }
}

impl EventLoopWaker for WinitEventLoopWaker {
    fn clone_box(&self) -> Box<dyn EventLoopWaker> {
        Box::new(self.clone())
    }

    fn wake(&self) {
        if let Ok(proxy) = self.proxy.lock() {
            let _ = proxy.send_event(AstralisEvent::Wake);
        }
    }
}

/// Active desktop browser state.
///
/// Field order is intentional: `egui_glow`, `engine`, `offscreen_ctx`, and
/// `window_rendering_context` MUST drop before `window` (Servo issue #36711).
struct DesktopState {
    chrome: BrowserChrome,
    egui_glow: EguiGlow,
    webdriver: WebDriverController,
    engine: Rc<BrowserEngine>,
    refresh_driver: Rc<DisplayRefreshDriver>,
    offscreen_ctx: Rc<OffscreenRenderingContext>,
    window_rendering_context: Rc<WindowRenderingContext>,
    modifiers: ModifiersState,
    last_mouse_logical: Point2D<f32, DeviceIndependentPixel>,
    last_webview_mouse: DevicePoint,
    pointer_in_webview: bool,
    webview_pointer_captured: bool,
    window_focused: bool,
    webview_focused: bool,
    last_focused_webview_id: Option<WebViewId>,
    active_ime_id: Option<EmbedderControlId>,
    active_ime_rect: Option<(DeviceIntRect, egui::Pos2, f32)>,
    next_egui_repaint: Option<Instant>,
    webview_needs_repaint: bool,
    egui_dirty: bool,
    redraw_requested: bool,
    devtools_capture_active: bool,
    egui_viewport_info: ViewportInfo,
    cached_chrome_primitives: Vec<ClippedPrimitive>,
    cached_egui_ppp: f32,
    chrome_cache_valid: bool,
    last_title: String,
    last_cursor: Cursor,
    // Keep `window` last so native surface stays alive until all GL contexts are destroyed.
    window: Window,
}

impl Drop for DesktopState {
    fn drop(&mut self) {
        let _ = self.engine.profile.flush_history();
        self.engine.shutdown();
        if self.offscreen_ctx.make_current().is_ok() {
            self.egui_glow.destroy();
        }
    }
}

struct WinitWindowHost<'a> {
    window: &'a Window,
    window_rendering_context: &'a WindowRenderingContext,
}

impl WebDriverWindowHost for WinitWindowHost<'_> {
    fn window_rect(&self) -> DeviceIndependentIntRect {
        let scale = Scale::<f32, DeviceIndependentPixel, DevicePixel>::new(
            self.window.scale_factor() as f32,
        );
        let outer_size = self.window.outer_size();
        let origin = self
            .window
            .outer_position()
            .map(|p| DeviceIntPoint::new(p.x, p.y))
            .unwrap_or_else(|_| DeviceIntPoint::zero());
        let rect = DeviceIntRect::from_origin_and_size(
            origin,
            DeviceIntSize::new(outer_size.width as i32, outer_size.height as i32),
        );
        convert_rect_to_css_pixel(rect, scale)
    }

    fn set_window_rect(&mut self, rect: DeviceIndependentIntRect) -> DeviceIndependentIntRect {
        let scale = Scale::<f32, DeviceIndependentPixel, DevicePixel>::new(
            self.window.scale_factor() as f32,
        );
        let phys = (rect.to_f32() * scale).round().to_i32();
        let target_size = PhysicalSize::new(phys.width().max(1) as u32, phys.height().max(1) as u32);
        if let Some(applied) = self.window.request_inner_size(target_size) {
            self.window_rendering_context.resize(applied);
        }
        self.window
            .set_outer_position(PhysicalPosition::new(phys.min.x, phys.min.y));
        self.window_rect()
    }

    fn maximize(&mut self) -> DeviceIndependentIntRect {
        self.window.set_maximized(true);
        self.window_rect()
    }
}

struct AstralisApp {
    cli: CliArgs,
    event_loop_proxy: EventLoopProxy<AstralisEvent>,
    waker: WinitEventLoopWaker,
    state: Option<DesktopState>,
    init_error: Option<anyhow::Error>,
}

impl AstralisApp {
    fn new(
        cli: CliArgs,
        event_loop_proxy: EventLoopProxy<AstralisEvent>,
        waker: WinitEventLoopWaker,
    ) -> Self {
        Self {
            cli,
            event_loop_proxy,
            waker,
            state: None,
            init_error: None,
        }
    }

    fn initialize(&mut self, event_loop: &ActiveEventLoop) -> Result<()> {
        let (width, height) = self.cli.window_dimensions()?;
        let initial_url = resolve_initial_url(&self.cli);
        let profile = BrowserProfile::from_cli(&self.cli)?;

        let mut window_attrs = Window::default_attributes()
            .with_title("Astralis")
            .with_inner_size(LogicalSize::new(width, height))
            .with_min_inner_size(LogicalSize::new(480u32, 320u32));

        #[cfg(target_os = "linux")]
        {
            use winit::platform::wayland::WindowAttributesExtWayland;
            window_attrs = window_attrs.with_name("org.astralis.Browser", "Astralis");
        }

        let window = event_loop
            .create_window(window_attrs)
            .map_err(|err| anyhow!("failed to create desktop window: {err}"))?;

        let inner_size = window.inner_size();
        let display_handle = event_loop
            .display_handle()
            .map_err(|err| anyhow!("failed to get display handle: {err}"))?;
        let window_handle = window
            .window_handle()
            .map_err(|err| anyhow!("failed to get window handle: {err}"))?;

        let initial_refresh_mhz = detect_monitor_refresh_rate_millihertz(&window);
        let refresh_driver = Rc::new(DisplayRefreshDriver::new(initial_refresh_mhz));
        info!(
            "Display refresh driver initialized at {:.2} Hz ({:?}/frame, monitor_detected={})",
            refresh_driver.refresh_rate_millihertz() as f64 / 1000.0,
            refresh_driver.frame_duration(),
            refresh_driver.has_detected_monitor_rate(),
        );

        let window_rendering_context = Rc::new(
            WindowRenderingContext::new_with_refresh_driver(
                display_handle,
                window_handle,
                inner_size,
                refresh_driver.clone(),
            )
            .map_err(|err| anyhow!("failed to create WindowRenderingContext: {err:?}"))?,
        );
        window_rendering_context
            .make_current()
            .map_err(|err| anyhow!("failed to make WindowRenderingContext current: {err:?}"))?;

        let gl_video_initialized = if self.cli.multiprocess {
            false
        } else {
            servo::Servo::initialize_gl_accelerated_media_for_window(&window_rendering_context)
        };

        let offscreen_ctx = Rc::new(window_rendering_context.offscreen_context(inner_size));
        let (gl_renderer, gl_vendor, gl_version) = {
            use glow::HasContext as _;
            let gl = offscreen_ctx.glow_gl_api();
            // SAFETY: `window_rendering_context.make_current()` succeeded above on this thread.
            unsafe {
                (
                    gl.get_parameter_string(glow::RENDERER),
                    gl.get_parameter_string(glow::VENDOR),
                    gl.get_parameter_string(glow::VERSION),
                )
            }
        };

        let egui_glow = EguiGlow::new(
            event_loop,
            offscreen_ctx.glow_gl_api(),
            None,
            None,
            false,
        );
        egui_glow.egui_ctx.options_mut(|opt| {
            opt.zoom_with_keyboard = false;
        });

        let engine = BrowserEngine::new(
            &self.cli,
            profile,
            self.waker.clone_box(),
            offscreen_ctx.clone(),
            false,
        )?;

        let gl_video_active = cfg!(feature = "media-gstreamer")
            && gl_video_initialized
            && engine.default_preferences.media_glvideo_enabled;
        let graphics_accel = crate::drm::GraphicsAccelStatus::from_gl_info(
            gl_renderer,
            gl_vendor,
            gl_version,
            gl_video_active,
        );
        info!(
            "Graphics renderer: '{}' (vendor: '{}', GL: '{}', page_rendering: {}, video_accel: {})",
            graphics_accel.gl_renderer,
            graphics_accel.gl_vendor,
            graphics_accel.gl_version,
            graphics_accel.page_rendering_label(),
            graphics_accel.video_accel_label(),
        );
        if !graphics_accel.hardware_rendering {
            warn!(
                "Software OpenGL rasterizer detected ('{}'); hardware GPU page rendering is inactive",
                graphics_accel.gl_renderer
            );
        }
        engine.set_graphics_accel_status(graphics_accel.clone());

        update_engine_geometry(&engine, &window);

        let webdriver = match self.cli.webdriver {
            Some(port) => WebDriverController::start(
                port,
                self.waker.clone_box(),
                engine.default_preferences.clone(),
            ),
            None => WebDriverController::disabled(),
        };

        engine.create_tab_with_context(
            initial_url.clone(),
            self.cli.incognito,
            offscreen_ctx.clone(),
        );

        let mut chrome = BrowserChrome::new(&initial_url, &engine.profile);
        chrome.set_graphics_accel_status(graphics_accel);
        chrome.set_event_loop_waker(self.waker.clone_box());
        if self.cli.allows_first_run_wizard() && !engine.profile.first_run_completed() {
            chrome.open_first_run_wizard(Arc::clone(&engine.profile), true);
        }
        let initial_ppp = window.scale_factor() as f32;
        window.request_redraw();

        let initial_active_wv = engine.active_webview().map(|wv| wv.id());
        let devtools_capture_active = engine.is_devtools_capture_enabled();
        self.state = Some(DesktopState {
            chrome,
            egui_glow,
            webdriver,
            engine,
            refresh_driver,
            offscreen_ctx,
            window_rendering_context,
            modifiers: ModifiersState::empty(),
            last_mouse_logical: Point2D::zero(),
            last_webview_mouse: DevicePoint::zero(),
            pointer_in_webview: false,
            webview_pointer_captured: false,
            window_focused: true,
            webview_focused: true,
            last_focused_webview_id: initial_active_wv,
            active_ime_id: None,
            active_ime_rect: None,
            next_egui_repaint: None,
            webview_needs_repaint: true,
            egui_dirty: true,
            redraw_requested: true,
            devtools_capture_active,
            egui_viewport_info: ViewportInfo::default(),
            cached_chrome_primitives: Vec::new(),
            cached_egui_ppp: initial_ppp,
            chrome_cache_valid: false,
            last_title: "Astralis".to_string(),
            last_cursor: Cursor::default(),
            window,
        });

        Ok(())
    }

    fn pump_and_check_exit(&mut self, event_loop: &ActiveEventLoop) {
        let Some(state) = self.state.as_mut() else {
            return;
        };

        sync_devtools_capture(state, self.cli.devtools.is_some());
        state.refresh_driver.fire_if_due(Instant::now());

        let mut host = WinitWindowHost {
            window: &state.window,
            window_rendering_context: &state.window_rendering_context,
        };
        state.webdriver.poll_messages(&state.engine, &mut host);
        state.engine.spin_event_loop();

        // Execute queued Servo WebView clipboard operations on `egui_winit`'s native
        // window-bound clipboard (`smithay-clipboard` on Wayland, shared `arboard` elsewhere).
        for op in state.engine.drain_clipboard_ops() {
            match op {
                PendingClipboardOp::Clear => {
                    state.egui_glow.egui_winit.set_clipboard_text(String::new());
                }
                PendingClipboardOp::SetText(text) => {
                    state.egui_glow.egui_winit.set_clipboard_text(text);
                }
                PendingClipboardOp::GetText(req) => {
                    let text = state
                        .egui_glow
                        .egui_winit
                        .clipboard_text()
                        .unwrap_or_default();
                    req.success(text);
                }
            }
        }

        // Keep Servo WebView focus and native OS IME synchronized across tab switches and input focus.
        let current_active_wv = state.engine.active_webview().map(|wv| wv.id());
        if current_active_wv != state.last_focused_webview_id {
            sync_webview_focus(state);
        }
        sync_os_ime(state);

        // Update OS window title when active tab changes.
        let desired_title = state
            .engine
            .active_tab_metadata()
            .map(|m| {
                if m.is_private {
                    format!("{} — Astralis (Private)", m.title)
                } else {
                    format!("{} — Astralis", m.title)
                }
            })
            .unwrap_or_else(|| "Astralis".to_string());
        if desired_title != state.last_title {
            state.window.set_title(&desired_title);
            state.last_title = desired_title;
        }

        // Apply WebView cursor changes directly to the OS window without marking `egui` dirty.
        let cursor_dirty = state.engine.take_needs_cursor_update();
        if let Some(meta) = state.engine.active_tab_metadata()
            && (cursor_dirty || meta.cursor != state.last_cursor)
            && meta.cursor != state.last_cursor
        {
            apply_servo_cursor(&state.window, &meta.cursor);
            state.last_cursor = meta.cursor;
        }

        let webview_dirty = state.engine.take_needs_repaint();
        let ui_dirty = state.engine.take_needs_ui_update();
        let chrome_async_dirty = state.chrome.has_pending_async_events();
        if webview_dirty {
            state.webview_needs_repaint = true;
        }
        if ui_dirty || chrome_async_dirty {
            state.egui_dirty = true;
        }
        if chrome_async_dirty {
            state.chrome_cache_valid = false;
        }
        if webview_dirty || ui_dirty || chrome_async_dirty {
            request_redraw_once(state);
        }

        let no_tabs_left = state.engine.all_webview_ids().is_empty();
        if state.engine.is_exit_requested()
            || (no_tabs_left && !state.webdriver.is_enabled())
        {
            let _ = state.engine.profile.flush_history();
            event_loop.exit();
        }
    }
}

impl ApplicationHandler<AstralisEvent> for AstralisApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.state.is_none()
            && let Err(err) = self.initialize(event_loop)
        {
            error!("Failed to initialize Astralis desktop UI: {err:#}");
            self.init_error = Some(err);
            event_loop.exit();
        }
        update_control_flow(self.state.as_ref(), event_loop);
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: AstralisEvent) {
        if let AstralisEvent::FileDialogCompleted(res) = event
            && let Some(state) = self.state.as_mut()
        {
            state.chrome.handle_file_dialog_result(res, &state.engine);
            state.egui_dirty = true;
            state.chrome_cache_valid = false;
            request_redraw_once(state);
        }
        self.pump_and_check_exit(event_loop);
        update_control_flow(self.state.as_ref(), event_loop);
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let mut woke_timer = false;
        if let Some(state) = self.state.as_mut() {
            let now = Instant::now();
            if state.refresh_driver.fire_if_due(now) {
                woke_timer = true;
            }
            if let Some(deadline) = state.next_egui_repaint
                && now >= deadline
            {
                state.next_egui_repaint = None;
                state.egui_dirty = true;
                request_redraw_once(state);
                woke_timer = true;
            }
            if let Some(autofill_deadline) = state.chrome.next_autofill_timer_deadline()
                && now >= autofill_deadline
            {
                state.egui_dirty = true;
                request_redraw_once(state);
                woke_timer = true;
            }
        }
        if woke_timer {
            self.pump_and_check_exit(event_loop);
        }
        update_control_flow(self.state.as_ref(), event_loop);
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        let Some(state) = self.state.as_mut() else {
            return;
        };

        let mut should_redraw = false;

        match &event {
            WindowEvent::CloseRequested => {
                let _ = state.engine.profile.flush_history();
                state.engine.request_exit();
                event_loop.exit();
                return;
            }
            WindowEvent::Resized(new_size) => {
                sync_monitor_refresh_rate(&state.window, &state.refresh_driver);
                if state.engine.has_active_context_menu() {
                    state.engine.dismiss_active_context_menu();
                    state.chrome.last_context_menu_rect = None;
                }
                if new_size.width > 0 && new_size.height > 0 {
                    state.window_rendering_context.resize(*new_size);
                    update_engine_geometry(&state.engine, &state.window);
                    state.webview_needs_repaint = true;
                    state.egui_dirty = true;
                    state.chrome_cache_valid = false;
                    should_redraw = true;
                }
            }
            WindowEvent::Moved(_) => {
                sync_monitor_refresh_rate(&state.window, &state.refresh_driver);
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                sync_monitor_refresh_rate(&state.window, &state.refresh_driver);
                if state.engine.has_active_context_menu() {
                    state.engine.dismiss_active_context_menu();
                    state.chrome.last_context_menu_rect = None;
                }
                update_engine_geometry(&state.engine, &state.window);
                state.webview_needs_repaint = true;
                state.egui_dirty = true;
                state.chrome_cache_valid = false;
                should_redraw = true;
            }
            WindowEvent::ModifiersChanged(mods) => {
                state.modifiers = mods.state();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let scale = state.window.scale_factor() as f32;
                state.last_mouse_logical =
                    Point2D::new(position.x as f32 / scale, position.y as f32 / scale);
                let origin_phys_x = state.chrome.webview_rect.min.x * scale;
                let origin_phys_y = state.chrome.webview_rect.min.y * scale;
                state.last_webview_mouse = DevicePoint::new(
                    position.x as f32 - origin_phys_x,
                    position.y as f32 - origin_phys_y,
                );
            }
            WindowEvent::ThemeChanged(winit_theme) => {
                state.egui_dirty = true;
                if let Some(wv) = state.engine.active_webview() {
                    wv.notify_theme_change(match winit_theme {
                        winit::window::Theme::Light => ServoTheme::Light,
                        winit::window::Theme::Dark => ServoTheme::Dark,
                    });
                }
            }
            WindowEvent::DroppedFile(path) => {
                state.egui_dirty = true;
                if let Ok(url) = Url::from_file_path(path) {
                    state.engine.navigate_active(url);
                }
            }
            WindowEvent::Focused(focused) => {
                state.window_focused = *focused;
                if *focused {
                    sync_monitor_refresh_rate(&state.window, &state.refresh_driver);
                } else {
                    if state.webview_pointer_captured {
                        state.webview_pointer_captured = false;
                        if let Some(webview) = state.engine.active_webview() {
                            webview.notify_input_event(mouse_button_event_from_winit(
                                MouseButton::Left,
                                ElementState::Released,
                                state.last_webview_mouse,
                            ));
                        }
                    }
                    if state.engine.has_active_context_menu() {
                        state.engine.dismiss_active_context_menu();
                        state.chrome.last_context_menu_rect = None;
                        state.chrome_cache_valid = false;
                        should_redraw = true;
                    }
                }
                sync_webview_focus(state);
                sync_os_ime(state);
                state.egui_dirty = true;
            }
            WindowEvent::RedrawRequested => {
                if !state.refresh_driver.has_detected_monitor_rate() {
                    sync_monitor_refresh_rate(&state.window, &state.refresh_driver);
                }
                should_redraw = true;
            }
            _ => {}
        }

        // Dismiss open right-click context menu on Escape before shortcuts or WebView delivery.
        if let WindowEvent::KeyboardInput {
            event: ref key_ev, ..
        } = event
        {
            if state.engine.has_active_context_menu()
                && key_ev.state == ElementState::Pressed
                && matches!(key_ev.logical_key, WinitKey::Named(NamedKey::Escape))
            {
                state.engine.dismiss_active_context_menu();
                state.chrome.last_context_menu_rect = None;
                state.egui_dirty = true;
                state.chrome_cache_valid = false;
                request_redraw_once(state);
                self.pump_and_check_exit(event_loop);
                update_control_flow(self.state.as_ref(), event_loop);
                return;
            }

            // Handle intercepted browser keyboard shortcuts before egui or Servo.
            let servo_kb = keyboard_event_from_winit(key_ev, state.modifiers);
            if let Some(shortcut) = match_browser_shortcut(&servo_kb) {
                execute_shortcut(state, shortcut);
                sync_devtools_capture(state, self.cli.devtools.is_some());
                state.egui_dirty = true;
                state.chrome_cache_valid = false;
                request_redraw_once(state);
                self.pump_and_check_exit(event_loop);
                update_control_flow(self.state.as_ref(), event_loop);
                return;
            }
        }

        // Render frame if resized or RedrawRequested.
        if should_redraw {
            state.redraw_requested = false;
            if let Err(err) = state.offscreen_ctx.make_current() {
                warn!("make_current failed during paint: {err:?}");
            } else {
                let has_modal_now = has_active_modal(&state.engine) || state.chrome.has_modal_open();
                let egui_popup_now = state.egui_glow.egui_ctx.any_popup_open();
                let context_menu_now = state.engine.has_active_context_menu();
                let active_wv = state.engine.active_webview();
                let blit_rect = state.chrome.last_webview_blit_rect();
                let wv_matches_cache = active_wv.as_ref().is_some_and(|wv| {
                    state.chrome.last_painted_webview_id() == Some(wv.id())
                        && blit_rect.is_some_and(|r| {
                            let sz = wv.size();
                            (sz.width as i32) == r.width() && (sz.height as i32) == r.height()
                        })
                });
                let can_use_cached_chrome = !state.egui_dirty
                    && state.chrome_cache_valid
                    && wv_matches_cache
                    && !has_modal_now
                    && !egui_popup_now
                    && !context_menu_now
                    && !state.chrome.has_active_overlay_or_async()
                    && !state.egui_glow.egui_ctx.has_requested_repaint();

                if can_use_cached_chrome {
                    if state.engine.take_needs_repaint() || state.webview_needs_repaint {
                        if let Some(wv) = active_wv {
                            wv.paint();
                        }
                        state.webview_needs_repaint = false;
                    }
                    state.window_rendering_context.prepare_for_rendering();
                    if let (Some(rect_in_parent), Some(render_to_parent)) =
                        (blit_rect, state.offscreen_ctx.render_to_parent_callback())
                    {
                        render_to_parent(state.egui_glow.painter.gl(), rect_in_parent);
                    }
                    let dimensions: [u32; 2] = state.window.inner_size().into();
                    state.egui_glow.painter.paint_primitives(
                        dimensions,
                        state.cached_egui_ppp,
                        &state.cached_chrome_primitives,
                    );
                    let present_start = Instant::now();
                    state.window_rendering_context.present();
                    state
                        .refresh_driver
                        .on_frame_presented(present_start, Instant::now());
                } else {
                    let engine = Rc::clone(&state.engine);
                    let offscreen = Rc::clone(&state.offscreen_ctx);
                    let chrome = &mut state.chrome;
                    let webview_needs_repaint = &mut state.webview_needs_repaint;
                    let is_window_fullscreen = state.window.fullscreen().is_some();
                    let mut actions = ChromeWindowActions::default();

                    let raw_input = state.egui_glow.egui_winit.take_egui_input(&state.window);
                    let egui::FullOutput {
                        platform_output,
                        mut textures_delta,
                        shapes,
                        pixels_per_point,
                        viewport_output,
                    } = state.egui_glow.egui_ctx.run_ui(raw_input, |ui| {
                        actions = chrome.render(
                            ui,
                            &engine,
                            &offscreen,
                            webview_needs_repaint,
                            is_window_fullscreen,
                        );
                    });

                    sync_devtools_capture(state, self.cli.devtools.is_some());

                    let mut keep_egui_dirty = false;
                    let mut min_repaint_delay: Option<Duration> = None;
                    for (_, ViewportOutput { commands, repaint_delay, .. }) in viewport_output {
                        if repaint_delay < Duration::from_secs(1) {
                            keep_egui_dirty = true;
                            min_repaint_delay = Some(match min_repaint_delay {
                                Some(cur) => cur.min(repaint_delay),
                                None => repaint_delay,
                            });
                        }
                        let mut actions_requested = Default::default();
                        egui_glow::egui_winit::process_viewport_commands(
                            &state.egui_glow.egui_ctx,
                            &mut state.egui_viewport_info,
                            commands,
                            &state.window,
                            &mut actions_requested,
                        );
                    }
                    if let Some(delay) = min_repaint_delay {
                        if delay.is_zero() {
                            state.next_egui_repaint = None;
                            request_redraw_once(state);
                        } else {
                            state.next_egui_repaint = Some(Instant::now() + delay);
                        }
                    } else {
                        state.next_egui_repaint = None;
                    }

                    let egui_ime_before = state.egui_glow.egui_winit.allow_ime();
                    state
                        .egui_glow
                        .egui_winit
                        .handle_platform_output(&state.window, platform_output);
                    if egui_ime_before && !state.egui_glow.egui_winit.allow_ime() {
                        // `egui_winit` just disabled OS IME after an egui TextEdit lost focus;
                        // clear our cached state so `sync_os_ime` re-enables IME if a web input is focused.
                        state.active_ime_id = None;
                        state.active_ime_rect = None;
                    }

                    let clipped_primitives =
                        state.egui_glow.egui_ctx.tessellate(shapes, pixels_per_point);
                    let dimensions: [u32; 2] = state.window.inner_size().into();

                    state.window_rendering_context.prepare_for_rendering();
                    state.egui_glow.painter.paint_and_update_textures(
                        dimensions,
                        pixels_per_point,
                        &clipped_primitives,
                        &mut textures_delta,
                    );
                    let present_start = Instant::now();
                    state.window_rendering_context.present();
                    state
                        .refresh_driver
                        .on_frame_presented(present_start, Instant::now());

                    // Cache only mesh primitives for pure-WebView frames (never cache stale FBO callbacks).
                    state.cached_chrome_primitives = clipped_primitives
                        .into_iter()
                        .filter(|cp| matches!(cp.primitive, egui::epaint::Primitive::Mesh(_)))
                        .collect();
                    state.cached_egui_ppp = pixels_per_point;
                    let context_menu_changed =
                        context_menu_now != state.engine.has_active_context_menu();
                    state.chrome_cache_valid =
                        !context_menu_changed && !state.engine.has_active_context_menu();
                    state.egui_dirty = keep_egui_dirty || context_menu_changed;
                    if context_menu_changed {
                        request_redraw_once(state);
                    }

                    if actions.focus_webview {
                        state.webview_focused = true;
                        state.egui_glow.egui_ctx.memory_mut(|m| {
                            if let Some(f) = m.focused() {
                                m.surrender_focus(f);
                            }
                        });
                        sync_webview_focus(state);
                        sync_os_ime(state);
                    }
                    if actions.toggle_fullscreen {
                        toggle_window_fullscreen(&state.window);
                        state.egui_dirty = true;
                        state.chrome_cache_valid = false;
                        state.webview_needs_repaint = true;
                        request_redraw_once(state);
                    }
                    if actions.open_new_window {
                        let open_incognito = state.engine.is_active_tab_private();
                        spawn_new_window(&self.cli, open_incognito);
                    }
                    if let Some(req) = actions.file_dialog {
                        spawn_file_dialog(&state.window, req, self.event_loop_proxy.clone());
                    }
                }
            }
        }

        // Route events between egui chrome and active Servo WebView.
        let pointer_in_webview = state
            .chrome
            .is_in_webview(state.last_mouse_logical.x, state.last_mouse_logical.y);
        let prev_pointer_in_webview = state.pointer_in_webview;
        match &event {
            WindowEvent::CursorMoved { .. } => {
                state.pointer_in_webview = pointer_in_webview;
            }
            WindowEvent::CursorLeft { .. } => {
                state.pointer_in_webview = false;
            }
            _ => {}
        }

        let context_menu_open = state.engine.has_active_context_menu();
        let pointer_in_context_menu = state.chrome.last_context_menu_rect.is_some_and(|r| {
            r.contains(egui::pos2(
                state.last_mouse_logical.x,
                state.last_mouse_logical.y,
            ))
        });
        let pointer_in_autofill_popup = state.chrome.last_autofill_popup_rect.is_some_and(|r| {
            r.contains(egui::pos2(
                state.last_mouse_logical.x,
                state.last_mouse_logical.y,
            ))
        });
        let outside_known_context_menu =
            state.chrome.last_context_menu_rect.is_some() && !pointer_in_context_menu;
        let mut suppress_webview_for_context_menu = context_menu_open;
        let mut reposition_right_click = false;

        if context_menu_open {
            match &event {
                WindowEvent::MouseWheel { .. } => {
                    state.engine.dismiss_active_context_menu();
                    state.chrome.last_context_menu_rect = None;
                    state.egui_dirty = true;
                    state.chrome_cache_valid = false;
                    request_redraw_once(state);
                }
                WindowEvent::MouseInput {
                    state: ElementState::Pressed,
                    button: MouseButton::Left | MouseButton::Middle,
                    ..
                } if outside_known_context_menu => {
                    state.engine.dismiss_active_context_menu();
                    state.chrome.last_context_menu_rect = None;
                    state.egui_dirty = true;
                    state.chrome_cache_valid = false;
                    request_redraw_once(state);
                }
                WindowEvent::MouseInput {
                    state: ElementState::Pressed,
                    button: MouseButton::Right,
                    ..
                } if outside_known_context_menu => {
                    state.engine.dismiss_active_context_menu();
                    state.chrome.last_context_menu_rect = None;
                    state.egui_dirty = true;
                    state.chrome_cache_valid = false;
                    request_redraw_once(state);
                    if pointer_in_webview {
                        suppress_webview_for_context_menu = false;
                        reposition_right_click = true;
                    }
                }
                // Never dismiss on Right-button release (which arrives shortly after opening the menu).
                WindowEvent::MouseInput {
                    state: ElementState::Released,
                    button: MouseButton::Right,
                    ..
                } => {}
                _ => {}
            }
        }

        let has_modal = has_active_modal(&state.engine) || state.chrome.has_modal_open();
        if (has_modal || suppress_webview_for_context_menu) && state.webview_pointer_captured {
            state.webview_pointer_captured = false;
        }
        let egui_ctx = &state.egui_glow.egui_ctx;
        let egui_popup_open = egui_ctx.any_popup_open();
        let egui_pointer_active =
            egui_ctx.egui_is_using_pointer() || egui_ctx.is_pointer_over_egui() || egui_popup_open;
        let egui_keyboard_active = egui_ctx.egui_wants_keyboard_input() || egui_popup_open;

        // Avoid forwarding pure WebView interaction events into egui (preventing `request_redraw()`
        // storms on every mouse move / wheel tick / key press over an active WebGPU or 3D canvas,
        // and during off-edge scrollbar thumb drags) once any chrome hover/popup/focus state has cleared.
        let skip_egui = matches!(event, WindowEvent::RedrawRequested)
            || reposition_right_click
            || (state.webview_pointer_captured
                && matches!(
                    event,
                    WindowEvent::CursorMoved { .. }
                        | WindowEvent::MouseInput {
                            button: MouseButton::Left,
                            state: ElementState::Released,
                            ..
                        }
                ))
            || (!has_modal
                && !context_menu_open
                && !pointer_in_autofill_popup
                && match &event {
                    WindowEvent::KeyboardInput { .. } | WindowEvent::Ime(_) => {
                        state.webview_focused && !egui_keyboard_active
                    }
                    WindowEvent::CursorMoved { .. } => {
                        pointer_in_webview && prev_pointer_in_webview && !egui_pointer_active
                    }
                    WindowEvent::MouseWheel { .. } => pointer_in_webview && !egui_pointer_active,
                    _ => false,
                });

        let egui_consumed = if !skip_egui {
            let resp = state.egui_glow.on_window_event(&state.window, &event);
            let suppress_redraw = !has_modal
                && !context_menu_open
                && state.webview_focused
                && !egui_keyboard_active
                && matches!(event, WindowEvent::ModifiersChanged(_));
            if resp.repaint && !suppress_redraw {
                state.egui_dirty = true;
                request_redraw_once(state);
            }
            if matches!(event, WindowEvent::CursorMoved { .. })
                && pointer_in_webview
                && !pointer_in_autofill_popup
                && !has_modal
                && !context_menu_open
            {
                false
            } else {
                resp.consumed
            }
        } else {
            false
        };

        if egui_consumed
            && matches!(
                event,
                WindowEvent::MouseInput {
                    state: ElementState::Pressed,
                    ..
                }
            )
            && !pointer_in_autofill_popup
            && state.webview_focused
        {
            state.webview_focused = false;
            sync_webview_focus(state);
        }

        let suppress_webview_for_autofill_popup = pointer_in_autofill_popup
            && !state.webview_pointer_captured
            && matches!(
                event,
                WindowEvent::CursorMoved { .. }
                    | WindowEvent::MouseInput { .. }
                    | WindowEvent::MouseWheel { .. }
            );

        if !egui_consumed
            && !has_modal
            && !suppress_webview_for_context_menu
            && !suppress_webview_for_autofill_popup
            && let Some(webview) = state.engine.active_webview()
        {
            let scale = state.window.scale_factor() as f32;
            let origin_phys_x = state.chrome.webview_rect.min.x * scale;
            let origin_phys_y = state.chrome.webview_rect.min.y * scale;

            match event {
                WindowEvent::CursorMoved { position, .. } => {
                    let rel = DevicePoint::new(
                        position.x as f32 - origin_phys_x,
                        position.y as f32 - origin_phys_y,
                    );
                    state.last_webview_mouse = rel;
                    if pointer_in_webview || state.webview_pointer_captured {
                        webview.notify_input_event(mouse_move_event(rel));
                    }
                }
                WindowEvent::CursorLeft { .. } => {
                    if !state.webview_pointer_captured {
                        webview.notify_input_event(mouse_left_viewport_event());
                    }
                }
                WindowEvent::MouseInput {
                    state: btn_state,
                    button,
                    ..
                } => {
                    if button == MouseButton::Left
                        && btn_state == ElementState::Released
                        && state.webview_pointer_captured
                    {
                        state.webview_pointer_captured = false;
                        webview.notify_input_event(mouse_button_event_from_winit(
                            button,
                            btn_state,
                            state.last_webview_mouse,
                        ));
                    } else if pointer_in_webview {
                        if matches!(button, MouseButton::Left | MouseButton::Right)
                            && btn_state == ElementState::Pressed
                        {
                            state.webview_focused = true;
                            sync_webview_focus(state);
                            let mut surrendered = false;
                            state.egui_glow.egui_ctx.memory_mut(|m| {
                                if let Some(f) = m.focused() {
                                    m.surrender_focus(f);
                                    surrendered = true;
                                }
                            });
                            if surrendered {
                                state.egui_dirty = true;
                                request_redraw_once(state);
                            }
                        }
                        if button == MouseButton::Back && btn_state == ElementState::Pressed {
                            webview.go_back(1);
                        } else if button == MouseButton::Forward
                            && btn_state == ElementState::Pressed
                        {
                            webview.go_forward(1);
                        } else {
                            if button == MouseButton::Left && btn_state == ElementState::Pressed {
                                state.webview_pointer_captured = true;
                            }
                            webview.notify_input_event(mouse_button_event_from_winit(
                                button,
                                btn_state,
                                state.last_webview_mouse,
                            ));
                        }
                    } else if btn_state == ElementState::Pressed {
                        state.webview_focused = false;
                        sync_webview_focus(state);
                    }
                }
                WindowEvent::MouseWheel { delta, .. } => {
                    if pointer_in_webview {
                        webview.notify_input_event(wheel_event_from_winit(
                            delta,
                            state.last_webview_mouse,
                            state.modifiers,
                        ));
                    }
                }
                WindowEvent::Touch(touch) => {
                    let rel = DevicePoint::new(
                        touch.location.x as f32 - origin_phys_x,
                        touch.location.y as f32 - origin_phys_y,
                    );
                    webview.notify_input_event(touch_event_from_winit(&touch, rel));
                }
                WindowEvent::PinchGesture { delta, .. } => {
                    webview.adjust_pinch_zoom(delta as f32 + 1.0, state.last_webview_mouse);
                }
                WindowEvent::KeyboardInput { event: key_ev, .. } => {
                    if state.webview_focused {
                        let kb = keyboard_event_from_winit(&key_ev, state.modifiers);
                        webview.notify_input_event(InputEvent::Keyboard(kb));
                    }
                }
                WindowEvent::Ime(ime) if state.webview_focused => match ime {
                    Ime::Preedit(text, range) if !text.is_empty() => {
                        webview.notify_input_event(InputEvent::Ime(ImeEvent::Update(text, range)));
                    }
                    Ime::Commit(text) => {
                        webview.notify_input_event(InputEvent::Ime(ImeEvent::Commit(text)));
                    }
                    Ime::Disabled if state.active_ime_id.take().is_some() => {
                        state.active_ime_rect = None;
                        webview.notify_input_event(InputEvent::Ime(ImeEvent::Dismissed));
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        self.pump_and_check_exit(event_loop);
        update_control_flow(self.state.as_ref(), event_loop);
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        if let Some(ref state) = self.state {
            let _ = state.engine.profile.flush_history();
        }
        // Explicitly drop DesktopState while the event loop is exiting cleanly.
        self.state = None;
    }
}

fn sync_webview_focus(state: &mut DesktopState) {
    let active_should_focus = state.window_focused && state.webview_focused;
    let active_id = state.engine.active_webview().map(|wv| wv.id());
    for wv_id in state.engine.all_webview_ids() {
        if let Some(wv) = state.engine.webview_by_id(wv_id) {
            wv.set_focused(active_should_focus && Some(wv_id) == active_id);
        }
    }
    state.last_focused_webview_id = active_id;
}

fn sync_os_ime(state: &mut DesktopState) {
    let allow_ime = state.window_focused && state.webview_focused;
    let desired = if allow_ime {
        state.engine.active_input_method_snapshot()
    } else {
        None
    };
    match desired {
        Some(ime) => {
            let scale = state.window.scale_factor() as f32;
            let webview_min = state.chrome.webview_rect.min;
            let key = (ime.position, webview_min, scale);
            let needs_enable = state.active_ime_id != Some(ime.control_id);
            let needs_area = needs_enable || state.active_ime_rect != Some(key);
            if needs_enable {
                state.active_ime_id = Some(ime.control_id);
                state.window.set_ime_allowed(true);
            }
            if needs_area {
                state.active_ime_rect = Some(key);
                let pos = ime.position.to_f32();
                let origin_x = webview_min.x * scale + pos.min.x;
                let origin_y = webview_min.y * scale + pos.min.y;
                state.window.set_ime_cursor_area(
                    PhysicalPosition::new(origin_x, origin_y),
                    PhysicalSize::new(pos.width().max(1.0), pos.height().max(1.0)),
                );
            }
        }
        None => {
            if state.active_ime_id.take().is_some() {
                state.active_ime_rect = None;
                state.window.set_ime_allowed(false);
            }
        }
    }
}

fn request_redraw_once(state: &mut DesktopState) {
    if !state.redraw_requested {
        state.redraw_requested = true;
        state.window.request_redraw();
    }
}

fn sync_devtools_capture(state: &mut DesktopState, cli_devtools_enabled: bool) {
    let want_enabled = state.chrome.devtools.open || cli_devtools_enabled;
    if want_enabled != state.devtools_capture_active {
        state.engine.set_devtools_capture_enabled(want_enabled);
        state.devtools_capture_active = want_enabled;
    }
}

fn detect_monitor_refresh_rate_millihertz(window: &Window) -> Option<u32> {
    window
        .current_monitor()
        .and_then(|m| m.refresh_rate_millihertz())
        .or_else(|| {
            window
                .primary_monitor()
                .and_then(|m| m.refresh_rate_millihertz())
        })
        .or_else(|| {
            window
                .available_monitors()
                .find_map(|m| m.refresh_rate_millihertz())
        })
}

fn sync_monitor_refresh_rate(window: &Window, refresh_driver: &DisplayRefreshDriver) {
    if let Some(mhz) = detect_monitor_refresh_rate_millihertz(window)
        && refresh_driver.update_refresh_rate_millihertz(mhz)
    {
        info!(
            "Display refresh rate updated to {:.2} Hz ({:?}/frame)",
            refresh_driver.refresh_rate_millihertz() as f64 / 1000.0,
            refresh_driver.frame_duration(),
        );
    }
}

fn update_control_flow(state: Option<&DesktopState>, event_loop: &ActiveEventLoop) {
    let mut earliest: Option<Instant> = None;
    if let Some(state) = state {
        for deadline in [
            state.refresh_driver.next_deadline(),
            state.next_egui_repaint,
            state.chrome.next_autofill_timer_deadline(),
        ]
        .into_iter()
        .flatten()
        {
            earliest = Some(match earliest {
                Some(cur) => cur.min(deadline),
                None => deadline,
            });
        }
    }
    match earliest {
        Some(deadline) => event_loop.set_control_flow(ControlFlow::WaitUntil(deadline)),
        None => event_loop.set_control_flow(ControlFlow::Wait),
    }
}

fn execute_shortcut(state: &mut DesktopState, shortcut: BrowserShortcut) {
    if state.engine.has_active_context_menu() {
        state.engine.dismiss_active_context_menu();
        state.chrome.last_context_menu_rect = None;
    }
    match shortcut {
        BrowserShortcut::NewTab => {
            state.chrome.omnibox_dirty = false;
            let url = Url::parse("astralis://newtab").expect("valid URL");
            state.engine.create_tab_with_context(
                url,
                state.engine.profile.is_incognito,
                state.offscreen_ctx.clone(),
            );
            state.chrome.focus_omnibox_requested = true;
            state.webview_focused = false;
        }
        BrowserShortcut::NewPrivateTab => {
            state.chrome.omnibox_dirty = false;
            let url = Url::parse("astralis://incognito").expect("valid URL");
            state.engine.create_tab_with_context(
                url,
                true,
                state.offscreen_ctx.clone(),
            );
            state.chrome.focus_omnibox_requested = true;
            state.webview_focused = false;
        }
        BrowserShortcut::CloseTab => {
            if let Some(wv) = state.engine.active_webview() {
                state.engine.close_tab(wv.id());
                if state.engine.profile.is_incognito {
                    state.chrome.invalidate_bookmarks_cache();
                }
            }
        }
        BrowserShortcut::ReopenClosedTab => {
            state.chrome.omnibox_dirty = false;
            state.engine.reopen_closed_tab();
        }
        BrowserShortcut::FocusOmnibox => {
            state.chrome.focus_omnibox_requested = true;
            state.webview_focused = false;
        }
        BrowserShortcut::Reload => {
            if let Some(wv) = state.engine.active_webview() {
                state.chrome.omnibox_dirty = false;
                wv.reload();
            }
        }
        BrowserShortcut::Back => {
            if let Some(wv) = state.engine.active_webview() {
                state.chrome.omnibox_dirty = false;
                wv.go_back(1);
            }
        }
        BrowserShortcut::Forward => {
            if let Some(wv) = state.engine.active_webview() {
                state.chrome.omnibox_dirty = false;
                wv.go_forward(1);
            }
        }
        BrowserShortcut::ZoomIn => {
            let cur = state
                .engine
                .active_tab_metadata()
                .map(|m| m.page_zoom)
                .unwrap_or(1.0);
            state.engine.set_active_zoom(cur + 0.1);
        }
        BrowserShortcut::ZoomOut => {
            let cur = state
                .engine
                .active_tab_metadata()
                .map(|m| m.page_zoom)
                .unwrap_or(1.0);
            state.engine.set_active_zoom(cur - 0.1);
        }
        BrowserShortcut::ZoomReset => {
            state.engine.set_active_zoom(1.0);
        }
        BrowserShortcut::ToggleBookmark => {
            state.chrome.trigger_bookmark_active(&state.engine);
            state.webview_focused = false;
        }
        BrowserShortcut::ToggleBookmarksBar => {
            state.chrome.toggle_bookmarks_bar(&state.engine.profile);
        }
        BrowserShortcut::ToggleBookmarksDrawer => {
            state.chrome.toggle_drawer(DrawerTab::Bookmarks);
        }
        BrowserShortcut::ToggleHistoryDrawer => {
            state.chrome.toggle_drawer(DrawerTab::History);
        }
        BrowserShortcut::FindInPage => {
            state.chrome.open_find_bar();
            state.webview_focused = false;
        }
        BrowserShortcut::SavePage => {
            state.chrome.request_save_page(&state.engine);
        }
        BrowserShortcut::PrintPage => {
            state.chrome.open_print_modal(&state.engine);
            state.webview_focused = false;
        }
        BrowserShortcut::OpenReadingMode => {
            state.chrome.request_reading_mode(&state.engine);
        }
        BrowserShortcut::ViewSource => {
            state.chrome.request_view_source(&state.engine);
        }
        BrowserShortcut::ToggleDevTools => {
            state.chrome.devtools.toggle();
        }
        BrowserShortcut::ToggleDevToolsConsole => {
            state.chrome.devtools.open_console();
            if state.chrome.devtools.open {
                state.webview_focused = false;
            }
        }
        BrowserShortcut::TogglePasswordsDrawer => {
            state.chrome.toggle_drawer(DrawerTab::Passwords);
        }
        BrowserShortcut::ToggleExtensionsDrawer => {
            state.chrome.toggle_drawer(DrawerTab::Extensions);
        }
        BrowserShortcut::ToggleSettingsDrawer => {
            state.chrome.toggle_drawer(DrawerTab::System);
        }
        BrowserShortcut::ToggleFullscreen => {
            toggle_window_fullscreen(&state.window);
            state.egui_dirty = true;
            state.chrome_cache_valid = false;
            state.webview_needs_repaint = true;
        }
        BrowserShortcut::DeleteBrowsingData => {
            state.chrome.open_delete_browsing_data_modal();
            state.webview_focused = false;
            state.egui_dirty = true;
        }
        BrowserShortcut::SwitchTabIndex(idx) => {
            state.chrome.omnibox_dirty = false;
            state.engine.activate_tab_by_index(idx);
        }
        BrowserShortcut::SwitchLastTab => {
            let count = state.engine.all_webview_ids().len();
            if count > 0 {
                state.chrome.omnibox_dirty = false;
                state.engine.activate_tab_by_index(count - 1);
            }
        }
        BrowserShortcut::NextTab => {
            let ids = state.engine.all_webview_ids();
            if !ids.is_empty()
                && let Some(active) = state.engine.active_webview().map(|w| w.id())
                && let Some(pos) = ids.iter().position(|&id| id == active)
            {
                state.chrome.omnibox_dirty = false;
                state.engine.activate_tab(ids[(pos + 1) % ids.len()]);
            }
        }
        BrowserShortcut::PrevTab => {
            let ids = state.engine.all_webview_ids();
            if !ids.is_empty()
                && let Some(active) = state.engine.active_webview().map(|w| w.id())
                && let Some(pos) = ids.iter().position(|&id| id == active)
            {
                state.chrome.omnibox_dirty = false;
                state.engine.activate_tab(ids[(pos + ids.len() - 1) % ids.len()]);
            }
        }
        BrowserShortcut::Quit => {
            state.engine.request_exit();
        }
    }
    sync_webview_focus(state);
    sync_os_ime(state);
}

fn toggle_window_fullscreen(window: &Window) {
    if window.fullscreen().is_some() {
        window.set_fullscreen(None);
    } else {
        window.set_fullscreen(Some(Fullscreen::Borderless(None)));
    }
}

fn spawn_new_window(cli: &CliArgs, incognito: bool) {
    let Ok(exe) = std::env::current_exe() else {
        warn!("Unable to determine current executable path for New Window");
        return;
    };
    let mut cmd = Command::new(exe);
    if incognito || cli.incognito {
        cmd.arg("--incognito");
    } else if cli.temporary_storage {
        cmd.arg("--temporary-storage");
    }
    if let Some(ref profile) = cli.profile {
        cmd.arg("--profile").arg(profile);
    }
    if let Some(ref config_dir) = cli.config_dir {
        cmd.arg("--config-dir").arg(config_dir);
    }
    if let Err(err) = cmd.spawn() {
        warn!("Failed to spawn new Astralis window: {err}");
    }
}

fn has_active_modal(engine: &BrowserEngine) -> bool {
    if !engine.shared.pending_permissions.borrow().is_empty() {
        return true;
    }
    if let Some(active_id) = engine.shared.active_tab_id.get()
        && let Some(controls) = engine.shared.embedder_controls.borrow().get(&active_id)
    {
        return controls
            .iter()
            .any(|c| matches!(c, servo::EmbedderControl::SimpleDialog(_)));
    }
    false
}

fn update_engine_geometry(engine: &BrowserEngine, window: &Window) {
    let scale_f64 = window.scale_factor();
    let scale = Scale::<f32, DeviceIndependentPixel, DevicePixel>::new(scale_f64 as f32);
    let monitor_size = window
        .current_monitor()
        .or_else(|| window.available_monitors().next())
        .map(|m| m.size())
        .unwrap_or_else(|| window.inner_size());
    let screen_size = Size2D::new(monitor_size.width as i32, monitor_size.height as i32);
    let outer_pos = window
        .outer_position()
        .map(|p| DeviceIntPoint::new(p.x, p.y))
        .unwrap_or_else(|_| DeviceIntPoint::zero());
    let outer_size = window.outer_size();
    let window_rect = DeviceIntRect::from_origin_and_size(
        outer_pos,
        DeviceIntSize::new(outer_size.width as i32, outer_size.height as i32),
    );
    engine.update_screen_geometry(
        ScreenGeometry {
            size: screen_size,
            available_size: screen_size,
            window_rect,
        },
        scale,
    );
}

fn apply_servo_cursor(window: &Window, cursor: &Cursor) {
    match cursor {
        Cursor::Named(named) => {
            if matches!(named, NamedCursor::None) {
                window.set_cursor_visible(false);
                return;
            }
            window.set_cursor_visible(true);
            let icon = match named {
                NamedCursor::Default => CursorIcon::Default,
                NamedCursor::Pointer => CursorIcon::Pointer,
                NamedCursor::ContextMenu => CursorIcon::ContextMenu,
                NamedCursor::Help => CursorIcon::Help,
                NamedCursor::Progress => CursorIcon::Progress,
                NamedCursor::Wait => CursorIcon::Wait,
                NamedCursor::Cell => CursorIcon::Cell,
                NamedCursor::Crosshair => CursorIcon::Crosshair,
                NamedCursor::Text => CursorIcon::Text,
                NamedCursor::VerticalText => CursorIcon::VerticalText,
                NamedCursor::Alias => CursorIcon::Alias,
                NamedCursor::Copy => CursorIcon::Copy,
                NamedCursor::Move => CursorIcon::Move,
                NamedCursor::NoDrop => CursorIcon::NoDrop,
                NamedCursor::NotAllowed => CursorIcon::NotAllowed,
                NamedCursor::Grab => CursorIcon::Grab,
                NamedCursor::Grabbing => CursorIcon::Grabbing,
                NamedCursor::EResize => CursorIcon::EResize,
                NamedCursor::NResize => CursorIcon::NResize,
                NamedCursor::NeResize => CursorIcon::NeResize,
                NamedCursor::NwResize => CursorIcon::NwResize,
                NamedCursor::SResize => CursorIcon::SResize,
                NamedCursor::SeResize => CursorIcon::SeResize,
                NamedCursor::SwResize => CursorIcon::SwResize,
                NamedCursor::WResize => CursorIcon::WResize,
                NamedCursor::EwResize => CursorIcon::EwResize,
                NamedCursor::NsResize => CursorIcon::NsResize,
                NamedCursor::NeswResize => CursorIcon::NeswResize,
                NamedCursor::NwseResize => CursorIcon::NwseResize,
                NamedCursor::ColResize => CursorIcon::ColResize,
                NamedCursor::RowResize => CursorIcon::RowResize,
                NamedCursor::AllScroll => CursorIcon::AllScroll,
                NamedCursor::ZoomIn => CursorIcon::ZoomIn,
                NamedCursor::ZoomOut => CursorIcon::ZoomOut,
                NamedCursor::None => CursorIcon::Default,
            };
            window.set_cursor(icon);
        }
        Cursor::Image(_) => {
            window.set_cursor_visible(true);
            window.set_cursor(CursorIcon::Default);
        }
    }
}

/// Runs the native `winit` desktop browser event loop.
pub fn run_desktop_app(cli: CliArgs) -> Result<()> {
    info!("Starting Astralis Desktop GUI v{}", crate::VERSION);
    let event_loop = EventLoop::<AstralisEvent>::with_user_event()
        .build()
        .map_err(|err| anyhow!("failed to build winit event loop: {err}"))?;
    let proxy = event_loop.create_proxy();
    let waker = WinitEventLoopWaker::new(proxy.clone());
    let mut app = AstralisApp::new(cli, proxy, waker);
    event_loop
        .run_app(&mut app)
        .map_err(|err| anyhow!("winit event loop terminated with error: {err}"))?;
    if let Some(err) = app.init_error {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn refresh_rate_clamping_and_durations() {
        assert_eq!(
            frame_duration_from_millihertz(DEFAULT_REFRESH_RATE_MILLIHERTZ),
            Duration::from_nanos(16_666_667)
        );
        assert_eq!(
            frame_duration_from_millihertz(120_000),
            Duration::from_nanos(8_333_333)
        );
        assert_eq!(
            frame_duration_from_millihertz(144_000),
            Duration::from_nanos(6_944_444)
        );
        assert_eq!(
            clamp_refresh_rate_millihertz(10_000),
            MIN_REFRESH_RATE_MILLIHERTZ
        );
        assert_eq!(
            clamp_refresh_rate_millihertz(360_000),
            MAX_REFRESH_RATE_MILLIHERTZ
        );

        let driver = DisplayRefreshDriver::new(None);
        assert!(!driver.has_detected_monitor_rate());
        assert_eq!(driver.refresh_rate_millihertz(), 60_000);
        assert!(driver.update_refresh_rate_millihertz(120_000));
        assert!(driver.has_detected_monitor_rate());
        assert_eq!(driver.refresh_rate_millihertz(), 120_000);
        assert!(!driver.update_refresh_rate_millihertz(120_000));
    }

    #[test]
    fn non_blocking_present_waits_for_refresh_deadline() {
        let driver = DisplayRefreshDriver::new(Some(60_000));
        let fired = Arc::new(AtomicUsize::new(0));
        let fired_clone = Arc::clone(&fired);
        driver.observe_next_frame(Box::new(move || {
            fired_clone.fetch_add(1, Ordering::Relaxed);
        }));

        let deadline = driver.next_deadline().expect("deadline scheduled");
        let start = Instant::now();
        // Fast non-blocking swap (<1ms) must not fire early.
        assert!(!driver.on_frame_presented(start, start + Duration::from_micros(250)));
        assert_eq!(fired.load(Ordering::Relaxed), 0);
        assert!(!driver.fire_if_due(deadline - Duration::from_millis(1)));
        assert_eq!(fired.load(Ordering::Relaxed), 0);

        // Once the frame deadline arrives, callbacks fire and deadline clears.
        assert!(driver.fire_if_due(deadline));
        assert_eq!(fired.load(Ordering::Relaxed), 1);
        assert!(driver.next_deadline().is_none());
    }

    #[test]
    fn vsync_blocked_present_locks_to_scanout_edge() {
        let driver = DisplayRefreshDriver::new(Some(60_000));
        let fired = Arc::new(AtomicUsize::new(0));

        // Cold-start frame whose present() blocks 6ms until hardware VSync locks phase immediately.
        let f1 = Arc::clone(&fired);
        driver.observe_next_frame(Box::new(move || {
            f1.fetch_add(1, Ordering::Relaxed);
        }));
        let p0_start = Instant::now();
        let p0_end = p0_start + Duration::from_millis(6);
        assert!(driver.on_frame_presented(p0_start, p0_end));
        assert_eq!(fired.load(Ordering::Relaxed), 1);

        // Subsequent frame whose present() blocks 14ms and returns 0.3ms before nominal 60Hz deadline
        // (e.g., 60.02Hz panel) fires right at the VSync edge.
        let f2 = Arc::clone(&fired);
        driver.observe_next_frame(Box::new(move || {
            f2.fetch_add(1, Ordering::Relaxed);
        }));
        let deadline = driver.next_deadline().expect("next deadline scheduled");
        let p1_end = deadline - Duration::from_micros(300);
        let p1_start = p1_end - Duration::from_millis(14);
        assert!(driver.on_frame_presented(p1_start, p1_end));
        assert_eq!(fired.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn slow_non_blocking_present_does_not_exceed_monitor_hz() {
        let driver = DisplayRefreshDriver::new(Some(60_000));
        let fired = Arc::new(AtomicUsize::new(0));

        // Seed steady-state phase anchor via first timer fire.
        let f0 = Arc::clone(&fired);
        driver.observe_next_frame(Box::new(move || {
            f0.fetch_add(1, Ordering::Relaxed);
        }));
        let d0 = driver.next_deadline().expect("d0");
        assert!(driver.fire_if_due(d0));

        // Next frame has a 4ms software swap finishing well before the next 16.67ms deadline.
        let f1 = Arc::clone(&fired);
        driver.observe_next_frame(Box::new(move || {
            f1.fetch_add(1, Ordering::Relaxed);
        }));
        let p_start = d0 + Duration::from_millis(1);
        let p_end = p_start + Duration::from_millis(4);
        assert!(!driver.on_frame_presented(p_start, p_end));
        assert_eq!(fired.load(Ordering::Relaxed), 1);
    }
}

