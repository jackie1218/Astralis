//! W3C WebDriver server integration for Astralis.
//!
//! Connects Servo's `webdriver_server` to [`BrowserEngine`] so both headless WPT runs
//! (`astralis --headless --webdriver <PORT>`) and headed desktop automation satisfy
//! Servo's full `WebDriverCommandMsg` contract.

use crossbeam_channel::{Receiver, unbounded};
use dpi::PhysicalSize;
use log::{error, info, warn};
use servo::{
    DeviceIndependentIntRect, DeviceIntPoint, DeviceIntRect, DeviceIntSize, EventLoopWaker,
    Preferences, ScreenshotCaptureError, WebDriverCommandMsg, WebDriverScriptCommand,
    WebViewId, convert_rect_to_css_pixel,
};
use url::Url;

use crate::engine::{BrowserEngine, make_screen_geometry};

/// Host-window callbacks used by [`WebDriverController`] when handling window geometry commands.
pub trait WebDriverWindowHost {
    fn window_rect(&self) -> DeviceIndependentIntRect;
    fn set_window_rect(&mut self, rect: DeviceIndependentIntRect) -> DeviceIndependentIntRect;
    fn maximize(&mut self) -> DeviceIndependentIntRect;
}

/// Default virtual window host used in headless mode.
pub struct VirtualWindowHost {
    pub origin: DeviceIntPoint,
    pub size: DeviceIntSize,
    pub screen_size: DeviceIntSize,
}

impl VirtualWindowHost {
    pub fn new(width: u32, height: u32) -> Self {
        let size = DeviceIntSize::new(width as i32, height as i32);
        Self {
            origin: DeviceIntPoint::zero(),
            size,
            screen_size: DeviceIntSize::new((width as i32) * 2, (height as i32) * 2),
        }
    }
}

impl WebDriverWindowHost for VirtualWindowHost {
    fn window_rect(&self) -> DeviceIndependentIntRect {
        DeviceIntRect::from_origin_and_size(self.origin, self.size).cast_unit()
    }

    fn set_window_rect(&mut self, rect: DeviceIndependentIntRect) -> DeviceIndependentIntRect {
        self.origin = DeviceIntPoint::new(rect.min.x, rect.min.y);
        self.size = DeviceIntSize::new(rect.width().max(1), rect.height().max(1));
        self.window_rect()
    }

    fn maximize(&mut self) -> DeviceIndependentIntRect {
        self.origin = DeviceIntPoint::zero();
        self.size = self.screen_size;
        self.window_rect()
    }
}

/// Manages an optional embedded WebDriver HTTP server and pumps incoming commands.
pub struct WebDriverController {
    port: Option<u16>,
    receiver: Option<Receiver<WebDriverCommandMsg>>,
}

impl WebDriverController {
    /// Creates an inactive WebDriver controller (when `--webdriver` is not enabled).
    pub fn disabled() -> Self {
        Self {
            port: None,
            receiver: None,
        }
    }

    /// Starts the embedded `webdriver_server` listening on `port`.
    pub fn start(
        port: u16,
        event_loop_waker: Box<dyn EventLoopWaker>,
        default_preferences: Preferences,
    ) -> Self {
        let (sender, receiver) = unbounded();
        webdriver_server::start_server(port, sender, event_loop_waker, default_preferences);
        info!("Astralis WebDriver server listening on port {port}");
        Self {
            port: Some(port),
            receiver: Some(receiver),
        }
    }

    /// Returns `true` if a WebDriver server is currently active.
    pub fn is_enabled(&self) -> bool {
        self.receiver.is_some()
    }

    /// Returns the listening WebDriver TCP port, if active.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// Drains and executes all pending [`WebDriverCommandMsg`] messages against `engine`.
    pub fn poll_messages(&self, engine: &BrowserEngine, host: &mut dyn WebDriverWindowHost) {
        let Some(receiver) = &self.receiver else {
            return;
        };

        while let Ok(msg) = receiver.try_recv() {
            self.handle_message(engine, host, msg);
        }
    }

    fn handle_message(
        &self,
        engine: &BrowserEngine,
        host: &mut dyn WebDriverWindowHost,
        msg: WebDriverCommandMsg,
    ) {
        match msg {
            WebDriverCommandMsg::ResetAllCookies(sender) => {
                engine.clear_all_cookies();
                let _ = sender.send(());
            }
            WebDriverCommandMsg::Shutdown => {
                engine.request_exit();
            }
            WebDriverCommandMsg::IsWebViewOpen(webview_id, sender) => {
                let is_open = engine.webview_by_id(webview_id).is_some();
                if let Err(err) = sender.send(is_open) {
                    warn!("Failed to respond to IsWebViewOpen: {err}");
                }
            }
            WebDriverCommandMsg::IsBrowsingContextOpen(..)
            | WebDriverCommandMsg::IsNavigationInProgress(..)
            | WebDriverCommandMsg::FocusBrowsingContext(..) => {
                engine.servo.execute_webdriver_command(msg);
            }
            WebDriverCommandMsg::AddLoadStatusSender(webview_id, ref sender) => {
                engine.set_webdriver_load_sender(webview_id, sender.clone());
                engine.servo.execute_webdriver_command(msg);
            }
            WebDriverCommandMsg::RemoveLoadStatusSender(webview_id) => {
                engine.remove_webdriver_load_sender(webview_id);
                engine.servo.execute_webdriver_command(msg);
            }
            WebDriverCommandMsg::NewWindow(_type_hint, response_sender) => {
                let url = Url::parse("about:blank").expect("valid about:blank URL");
                let webview = engine.create_tab(url, engine.profile.is_incognito);
                if let Err(err) = response_sender.send(webview.id()) {
                    warn!("Failed to send NewWindow response: {err}");
                }
            }
            WebDriverCommandMsg::CloseWebView(webview_id, response_sender) => {
                engine.close_tab(webview_id);
                if let Err(err) = response_sender.send(()) {
                    warn!("Failed to send CloseWebView response: {err}");
                }
            }
            WebDriverCommandMsg::SelectWebViewForInteraction(webview_id) => {
                if engine.webview_by_id(webview_id).is_some() {
                    engine.activate_tab(webview_id);
                }
            }
            WebDriverCommandMsg::GetWebViewSelectedForInteraction(sender) => {
                let selected = engine.active_webview().map(|wv| wv.id());
                if let Err(err) = sender.send(selected) {
                    warn!("Failed to send GetWebViewSelectedForInteraction response: {err}");
                }
            }
            WebDriverCommandMsg::GetAllWebViews(response_sender) => {
                let ids: Vec<WebViewId> = engine.all_webview_ids();
                if let Err(err) = response_sender.send(ids) {
                    warn!("Failed to send GetAllWebViews response: {err}");
                }
            }
            WebDriverCommandMsg::GetWindowRect(_webview_id, response_sender) => {
                if let Err(err) = response_sender.send(host.window_rect()) {
                    warn!("Failed to send GetWindowRect response: {err}");
                }
            }
            WebDriverCommandMsg::MaximizeWebView(webview_id, response_sender) => {
                let rect = host.maximize();
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    let w = rect.width().max(1) as u32;
                    let h = rect.height().max(1) as u32;
                    webview.resize(PhysicalSize::new(w, h));
                    engine.update_screen_geometry(
                        make_screen_geometry(w, h),
                        engine.shared.hidpi_scale.get(),
                    );
                }
                if let Err(err) = response_sender.send(rect) {
                    warn!("Failed to send MaximizeWebView response: {err}");
                }
            }
            WebDriverCommandMsg::SetWindowRect(webview_id, requested_rect, size_sender) => {
                let updated = host.set_window_rect(requested_rect);
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    let scale = engine.shared.hidpi_scale.get();
                    let phys = (updated.to_f32() * scale).round().to_i32();
                    let w = phys.width().max(1) as u32;
                    let h = phys.height().max(1) as u32;
                    webview.resize(PhysicalSize::new(w, h));
                    engine.update_screen_geometry(make_screen_geometry(w, h), scale);
                }
                if let Err(err) = size_sender.send(updated) {
                    warn!("Failed to send SetWindowRect response: {err}");
                }
            }
            WebDriverCommandMsg::GetViewportSize(webview_id, response_sender) => {
                let scale = engine.shared.hidpi_scale.get();
                let size = if let Some(webview) = engine.webview_by_id(webview_id) {
                    webview.size() / scale
                } else {
                    let rect = host.window_rect();
                    euclid::Size2D::new(rect.width() as f32, rect.height() as f32)
                };
                if let Err(err) = response_sender.send(size) {
                    warn!("Failed to send GetViewportSize response: {err}");
                }
            }
            WebDriverCommandMsg::LoadUrl(webview_id, url) => {
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    engine.dismiss_controls_for_webview(webview_id);
                    engine.navigate_webview(&webview, url);
                }
            }
            WebDriverCommandMsg::Refresh(webview_id) => {
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    webview.reload();
                }
            }
            WebDriverCommandMsg::GoBack(webview_id) => {
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    webview.go_back(1);
                }
            }
            WebDriverCommandMsg::GoForward(webview_id) => {
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    webview.go_forward(1);
                }
            }
            WebDriverCommandMsg::InputEvent(webview_id, input_event, response_sender) => {
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    let event_id = webview.notify_input_event(input_event);
                    if let Some(sender) = response_sender {
                        engine.track_webdriver_input_event(event_id, webview_id, sender);
                    }
                } else {
                    error!("WebDriver InputEvent for missing WebView {webview_id:?}");
                }
            }
            WebDriverCommandMsg::ScriptCommand(_, ref script_command) => {
                match script_command {
                    WebDriverScriptCommand::ExecuteScriptWithCallback(_, response_sender) => {
                        engine.set_script_interrupt_sender(Some(response_sender.clone()));
                    }
                    _ => {
                        engine.set_script_interrupt_sender(None);
                    }
                }
                engine.servo.execute_webdriver_command(msg);
            }
            WebDriverCommandMsg::CurrentUserPrompt(webview_id, response_sender) => {
                let prompt = engine.current_user_prompt_type(webview_id);
                if let Err(err) = response_sender.send(prompt) {
                    warn!("Failed to send CurrentUserPrompt response: {err}");
                }
            }
            WebDriverCommandMsg::HandleUserPrompt(webview_id, action, response_sender) => {
                let result = engine
                    .respond_to_active_simple_dialog(webview_id, action)
                    .ok_or(());
                if let Err(err) = response_sender.send(result) {
                    warn!("Failed to send HandleUserPrompt response: {err}");
                }
            }
            WebDriverCommandMsg::GetAlertText(webview_id, response_sender) => {
                let result = engine.newest_dialog_message(webview_id).ok_or(());
                if let Err(err) = response_sender.send(result) {
                    warn!("Failed to send GetAlertText response: {err}");
                }
            }
            WebDriverCommandMsg::SendAlertText(webview_id, text) => {
                engine.set_newest_prompt_text(webview_id, &text);
            }
            WebDriverCommandMsg::TakeScreenshot(webview_id, rect, result_sender) => {
                if let Some(webview) = engine.webview_by_id(webview_id) {
                    let converted = rect.map(|r| r.to_box2d().into());
                    webview.take_screenshot(converted, move |result| {
                        if let Err(err) = result_sender.send(result) {
                            warn!("Failed to send TakeScreenshot response: {err}");
                        }
                    });
                } else {
                    let _ = result_sender.send(Err(ScreenshotCaptureError::WebViewDoesNotExist));
                }
            }
        }
    }
}

/// Converts a physical window rectangle and scale factor into a CSS-pixel `DeviceIndependentIntRect`.
pub fn physical_rect_to_css(
    rect: DeviceIntRect,
    scale: euclid::Scale<f32, servo::DeviceIndependentPixel, servo::DevicePixel>,
) -> DeviceIndependentIntRect {
    convert_rect_to_css_pixel(rect, scale)
}
