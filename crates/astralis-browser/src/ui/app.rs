//! Cross-platform `winit 0.30` desktop application shell for Astralis.
//!
//! Owns the native window, Servo `WindowRenderingContext` / `OffscreenRenderingContext`,
//! `EguiGlow` chrome surface, [`BrowserEngine`], and optional [`WebDriverController`].

use std::rc::Rc;
use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use dpi::{LogicalSize, PhysicalPosition, PhysicalSize};
use egui_glow::EguiGlow;
use euclid::{Point2D, Scale, Size2D};
use log::{error, info, warn};
use raw_window_handle::{HasDisplayHandle, HasWindowHandle};
use servo::{
    Cursor, DeviceIndependentIntRect, DeviceIndependentPixel, DeviceIntPoint, DeviceIntRect,
    DeviceIntSize, DevicePixel, DevicePoint, EventLoopWaker, ImeEvent, InputEvent, NamedCursor,
    OffscreenRenderingContext, RenderingContext, ScreenGeometry, Theme as ServoTheme,
    WindowRenderingContext, convert_rect_to_css_pixel,
};
use url::Url;
use winit::application::ApplicationHandler;
use winit::event::{ElementState, Ime, MouseButton, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::ModifiersState;
use winit::window::{CursorIcon, Window, WindowId};

use crate::cli::CliArgs;
use crate::engine::BrowserEngine;
use crate::headless::resolve_initial_url;
use crate::profile::BrowserProfile;
use crate::ui::chrome::{BrowserChrome, DrawerTab};
use crate::ui::input::{
    BrowserShortcut, keyboard_event_from_winit, match_browser_shortcut,
    mouse_button_event_from_winit, mouse_left_viewport_event, mouse_move_event,
    touch_event_from_winit, wheel_event_from_winit,
};
use crate::webdriver::{WebDriverController, WebDriverWindowHost};

/// Custom user events injected into the `winit` event loop.
#[derive(Debug, Clone)]
pub enum AstralisEvent {
    Wake,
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
    offscreen_ctx: Rc<OffscreenRenderingContext>,
    window_rendering_context: Rc<WindowRenderingContext>,
    modifiers: ModifiersState,
    last_mouse_logical: Point2D<f32, DeviceIndependentPixel>,
    last_webview_mouse: DevicePoint,
    pointer_in_webview: bool,
    webview_focused: bool,
    webview_needs_repaint: bool,
    last_title: String,
    last_cursor: Cursor,
    // Keep `window` last so native surface stays alive until all GL contexts are destroyed.
    window: Window,
}

impl Drop for DesktopState {
    fn drop(&mut self) {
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
    waker: WinitEventLoopWaker,
    state: Option<DesktopState>,
    init_error: Option<anyhow::Error>,
}

impl AstralisApp {
    fn new(cli: CliArgs, waker: WinitEventLoopWaker) -> Self {
        Self {
            cli,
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

        let window_rendering_context = Rc::new(
            WindowRenderingContext::new(display_handle, window_handle, inner_size)
                .map_err(|err| anyhow!("failed to create WindowRenderingContext: {err:?}"))?,
        );
        window_rendering_context
            .make_current()
            .map_err(|err| anyhow!("failed to make WindowRenderingContext current: {err:?}"))?;

        let offscreen_ctx = Rc::new(window_rendering_context.offscreen_context(inner_size));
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

        let chrome = BrowserChrome::new(&initial_url, &engine.profile);
        window.request_redraw();

        self.state = Some(DesktopState {
            chrome,
            egui_glow,
            webdriver,
            engine,
            offscreen_ctx,
            window_rendering_context,
            modifiers: ModifiersState::empty(),
            last_mouse_logical: Point2D::zero(),
            last_webview_mouse: DevicePoint::zero(),
            pointer_in_webview: false,
            webview_focused: true,
            webview_needs_repaint: true,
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

        let mut host = WinitWindowHost {
            window: &state.window,
            window_rendering_context: &state.window_rendering_context,
        };
        state.webdriver.poll_messages(&state.engine, &mut host);
        state.engine.spin_event_loop();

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

        // Update OS cursor icon when web content changes cursor.
        if let Some(meta) = state.engine.active_tab_metadata()
            && meta.cursor != state.last_cursor
        {
            apply_servo_cursor(&state.window, &meta.cursor);
            state.last_cursor = meta.cursor;
        }

        let webview_dirty = state.engine.take_needs_repaint();
        let ui_dirty = state.engine.take_needs_ui_update();
        if webview_dirty {
            state.webview_needs_repaint = true;
        }
        if webview_dirty || ui_dirty {
            state.window.request_redraw();
        }

        let no_tabs_left = state.engine.all_webview_ids().is_empty();
        if state.engine.is_exit_requested()
            || (no_tabs_left && !state.webdriver.is_enabled())
        {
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
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, _event: AstralisEvent) {
        self.pump_and_check_exit(event_loop);
        event_loop.set_control_flow(ControlFlow::Wait);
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
                state.engine.request_exit();
                event_loop.exit();
                return;
            }
            WindowEvent::Resized(new_size) => {
                if new_size.width > 0 && new_size.height > 0 {
                    state.window_rendering_context.resize(*new_size);
                    update_engine_geometry(&state.engine, &state.window);
                    state.webview_needs_repaint = true;
                    should_redraw = true;
                }
            }
            WindowEvent::ScaleFactorChanged { .. } => {
                update_engine_geometry(&state.engine, &state.window);
                state.webview_needs_repaint = true;
                should_redraw = true;
            }
            WindowEvent::ModifiersChanged(mods) => {
                state.modifiers = mods.state();
            }
            WindowEvent::CursorMoved { position, .. } => {
                let scale = state.window.scale_factor() as f32;
                state.last_mouse_logical =
                    Point2D::new(position.x as f32 / scale, position.y as f32 / scale);
            }
            WindowEvent::ThemeChanged(winit_theme) => {
                if let Some(wv) = state.engine.active_webview() {
                    wv.notify_theme_change(match winit_theme {
                        winit::window::Theme::Light => ServoTheme::Light,
                        winit::window::Theme::Dark => ServoTheme::Dark,
                    });
                }
            }
            WindowEvent::DroppedFile(path) => {
                if let Ok(url) = Url::from_file_path(path) {
                    state.engine.navigate_active(url);
                }
            }
            WindowEvent::RedrawRequested => {
                should_redraw = true;
            }
            _ => {}
        }

        // Handle intercepted browser keyboard shortcuts before egui or Servo.
        if let WindowEvent::KeyboardInput {
            event: ref key_ev, ..
        } = event
        {
            let servo_kb = keyboard_event_from_winit(key_ev, state.modifiers);
            if let Some(shortcut) = match_browser_shortcut(&servo_kb) {
                execute_shortcut(state, shortcut);
                state.window.request_redraw();
                self.pump_and_check_exit(event_loop);
                event_loop.set_control_flow(ControlFlow::Wait);
                return;
            }
        }

        // Render frame if resized or RedrawRequested.
        if should_redraw {
            if let Err(err) = state.offscreen_ctx.make_current() {
                warn!("make_current failed during paint: {err:?}");
            } else {
                let engine = Rc::clone(&state.engine);
                let offscreen = Rc::clone(&state.offscreen_ctx);
                let chrome = &mut state.chrome;
                let webview_needs_repaint = &mut state.webview_needs_repaint;
                state.egui_glow.run(&state.window, |ui| {
                    chrome.render(ui, &engine, &offscreen, webview_needs_repaint);
                });
                state.window_rendering_context.prepare_for_rendering();
                state.egui_glow.paint(&state.window);
                state.window_rendering_context.present();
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

        let has_modal = has_active_modal(&state.engine) || state.chrome.has_modal_open();
        let egui_ctx = &state.egui_glow.egui_ctx;
        let egui_popup_open = egui_ctx.any_popup_open();
        let egui_pointer_active =
            egui_ctx.egui_is_using_pointer() || egui_ctx.is_pointer_over_egui() || egui_popup_open;
        let egui_keyboard_active = egui_ctx.egui_wants_keyboard_input() || egui_popup_open;

        // Avoid forwarding pure WebView interaction events into egui (preventing `request_redraw()`
        // storms on every mouse move / wheel tick / key press over an active WebGPU or 3D canvas)
        // once any chrome hover/popup/focus state has cleared.
        let skip_egui = matches!(event, WindowEvent::RedrawRequested)
            || (!has_modal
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
                && state.webview_focused
                && !egui_keyboard_active
                && matches!(event, WindowEvent::ModifiersChanged(_));
            if resp.repaint && !suppress_redraw {
                state.window.request_redraw();
            }
            if matches!(event, WindowEvent::CursorMoved { .. }) && pointer_in_webview && !has_modal
            {
                false
            } else {
                resp.consumed
            }
        } else {
            false
        };

        if !egui_consumed
            && !has_modal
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
                    if pointer_in_webview {
                        webview.notify_input_event(mouse_move_event(rel));
                    }
                }
                WindowEvent::CursorLeft { .. } => {
                    webview.notify_input_event(mouse_left_viewport_event());
                }
                WindowEvent::MouseInput {
                    state: btn_state,
                    button,
                    ..
                } => {
                    if pointer_in_webview {
                        if matches!(button, MouseButton::Left | MouseButton::Right)
                            && btn_state == ElementState::Pressed
                        {
                            state.webview_focused = true;
                            state.egui_glow.egui_ctx.memory_mut(|m| {
                                if let Some(f) = m.focused() {
                                    m.surrender_focus(f);
                                }
                            });
                        }
                        if button == MouseButton::Back && btn_state == ElementState::Pressed {
                            webview.go_back(1);
                        } else if button == MouseButton::Forward
                            && btn_state == ElementState::Pressed
                        {
                            webview.go_forward(1);
                        } else {
                            webview.notify_input_event(mouse_button_event_from_winit(
                                button,
                                btn_state,
                                state.last_webview_mouse,
                            ));
                        }
                    } else if btn_state == ElementState::Pressed {
                        state.webview_focused = false;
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
                    Ime::Disabled => {
                        webview.notify_input_event(InputEvent::Ime(ImeEvent::Dismissed));
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        self.pump_and_check_exit(event_loop);
        event_loop.set_control_flow(ControlFlow::Wait);
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        // Explicitly drop DesktopState while the event loop is exiting cleanly.
        self.state = None;
    }
}

fn execute_shortcut(state: &mut DesktopState, shortcut: BrowserShortcut) {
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
    let waker = WinitEventLoopWaker::new(event_loop.create_proxy());
    let mut app = AstralisApp::new(cli, waker);
    event_loop
        .run_app(&mut app)
        .map_err(|err| anyhow!("winit event loop terminated with error: {err}"))?;
    if let Some(err) = app.init_error {
        return Err(err);
    }
    Ok(())
}
