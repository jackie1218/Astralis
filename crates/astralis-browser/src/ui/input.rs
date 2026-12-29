//! Complete `winit 0.30` -> `servo::InputEvent` conversion and browser keyboard shortcuts.
//!
//! Matches Servo's `keyboard_types` mappings across Linux, macOS, and Windows.

use keyboard_types::{Code, Key, KeyState, Location, Modifiers, NamedKey, ShortcutMatcher};
use servo::{
    DevicePoint, InputEvent, KeyboardEvent, MouseButton as ServoMouseButton, MouseButtonAction,
    MouseButtonEvent, MouseLeftViewportEvent, MouseMoveEvent, TouchEvent, TouchEventType, TouchId,
    TouchPointerType, WheelDelta, WheelEvent, WheelMode,
};
use winit::event::{ElementState, KeyEvent, MouseButton, MouseScrollDelta, Touch, TouchPhase};
use winit::keyboard::{
    Key as WinitKey, KeyCode, KeyLocation as WinitKeyLocation, ModifiersState,
    NamedKey as WinitNamedKey, PhysicalKey,
};

/// Logical pixels scrolled per mouse-wheel line tick (horizontal).
pub const LINE_WIDTH: f32 = 38.0;
/// Logical pixels scrolled per mouse-wheel line tick (vertical).
pub const LINE_HEIGHT: f32 = 38.0;

/// Primary command modifier: `Cmd` on macOS, `Ctrl` on Linux/Windows.
#[cfg(target_os = "macos")]
pub const CMD_OR_CONTROL: Modifiers = Modifiers::META;
/// Primary command modifier: `Cmd` on macOS, `Ctrl` on Linux/Windows.
#[cfg(not(target_os = "macos"))]
pub const CMD_OR_CONTROL: Modifiers = Modifiers::CONTROL;

/// Navigation back/forward modifier: `Cmd` on macOS, `Alt` on Linux/Windows.
#[cfg(target_os = "macos")]
pub const CMD_OR_ALT: Modifiers = Modifiers::META;
/// Navigation back/forward modifier: `Cmd` on macOS, `Alt` on Linux/Windows.
#[cfg(not(target_os = "macos"))]
pub const CMD_OR_ALT: Modifiers = Modifiers::ALT;

/// Browser-level keyboard shortcut actions intercepted before forwarding to web content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserShortcut {
    NewTab,
    NewPrivateTab,
    CloseTab,
    ReopenClosedTab,
    FocusOmnibox,
    Reload,
    Back,
    Forward,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ToggleBookmark,
    ToggleBookmarksBar,
    ToggleBookmarksDrawer,
    ToggleHistoryDrawer,
    FindInPage,
    ViewSource,
    ToggleDevTools,
    ToggleDevToolsConsole,
    TogglePasswordsDrawer,
    ToggleExtensionsDrawer,
    ToggleSettingsDrawer,
    ToggleFullscreen,
    DeleteBrowsingData,
    SavePage,
    PrintPage,
    OpenReadingMode,
    SwitchTabIndex(usize),
    SwitchLastTab,
    NextTab,
    PrevTab,
    Quit,
}

/// Evaluates whether `key_event` matches an Astralis browser shortcut.
pub fn match_browser_shortcut(key_event: &KeyboardEvent) -> Option<BrowserShortcut> {
    if key_event.event.state != KeyState::Down {
        return None;
    }

    let mut matched = None;
    let cmd_shift = CMD_OR_CONTROL | Modifiers::SHIFT;
    let alt_shift = Modifiers::ALT | Modifiers::SHIFT;

    ShortcutMatcher::from_event(key_event.event.clone())
        .shortcut(CMD_OR_CONTROL, 't', || matched = Some(BrowserShortcut::NewTab))
        .shortcut(CMD_OR_CONTROL, 'T', || matched = Some(BrowserShortcut::NewTab))
        .shortcut(cmd_shift, 't', || matched = Some(BrowserShortcut::ReopenClosedTab))
        .shortcut(cmd_shift, 'T', || matched = Some(BrowserShortcut::ReopenClosedTab))
        .shortcut(cmd_shift, 'n', || matched = Some(BrowserShortcut::NewPrivateTab))
        .shortcut(cmd_shift, 'N', || matched = Some(BrowserShortcut::NewPrivateTab))
        .shortcut(CMD_OR_CONTROL, 'w', || matched = Some(BrowserShortcut::CloseTab))
        .shortcut(CMD_OR_CONTROL, 'W', || matched = Some(BrowserShortcut::CloseTab))
        .shortcut(CMD_OR_CONTROL, 'l', || matched = Some(BrowserShortcut::FocusOmnibox))
        .shortcut(CMD_OR_CONTROL, 'L', || matched = Some(BrowserShortcut::FocusOmnibox))
        .shortcut(CMD_OR_CONTROL, 'r', || matched = Some(BrowserShortcut::Reload))
        .shortcut(CMD_OR_CONTROL, 'R', || matched = Some(BrowserShortcut::Reload))
        .shortcut(CMD_OR_CONTROL, 's', || matched = Some(BrowserShortcut::SavePage))
        .shortcut(CMD_OR_CONTROL, 'S', || matched = Some(BrowserShortcut::SavePage))
        .shortcut(CMD_OR_CONTROL, 'p', || matched = Some(BrowserShortcut::PrintPage))
        .shortcut(CMD_OR_CONTROL, 'P', || matched = Some(BrowserShortcut::PrintPage))
        .shortcut(alt_shift, 'r', || {
            matched = Some(BrowserShortcut::OpenReadingMode);
        })
        .shortcut(alt_shift, 'R', || {
            matched = Some(BrowserShortcut::OpenReadingMode);
        })
        .shortcut(CMD_OR_ALT, Key::Named(NamedKey::ArrowLeft), || {
            matched = Some(BrowserShortcut::Back);
        })
        .shortcut(CMD_OR_ALT, Key::Named(NamedKey::ArrowRight), || {
            matched = Some(BrowserShortcut::Forward);
        })
        .shortcut(CMD_OR_CONTROL, '+', || matched = Some(BrowserShortcut::ZoomIn))
        .shortcut(CMD_OR_CONTROL, '=', || matched = Some(BrowserShortcut::ZoomIn))
        .shortcut(cmd_shift, '+', || matched = Some(BrowserShortcut::ZoomIn))
        .shortcut(CMD_OR_CONTROL, '-', || matched = Some(BrowserShortcut::ZoomOut))
        .shortcut(CMD_OR_CONTROL, '0', || matched = Some(BrowserShortcut::ZoomReset))
        .shortcut(CMD_OR_CONTROL, 'd', || matched = Some(BrowserShortcut::ToggleBookmark))
        .shortcut(CMD_OR_CONTROL, 'D', || matched = Some(BrowserShortcut::ToggleBookmark))
        .shortcut(cmd_shift, 'b', || matched = Some(BrowserShortcut::ToggleBookmarksBar))
        .shortcut(cmd_shift, 'B', || matched = Some(BrowserShortcut::ToggleBookmarksBar))
        .shortcut(cmd_shift, 'o', || matched = Some(BrowserShortcut::ToggleBookmarksDrawer))
        .shortcut(cmd_shift, 'O', || matched = Some(BrowserShortcut::ToggleBookmarksDrawer))
        .shortcut(CMD_OR_CONTROL, 'h', || matched = Some(BrowserShortcut::ToggleHistoryDrawer))
        .shortcut(CMD_OR_CONTROL, 'H', || matched = Some(BrowserShortcut::ToggleHistoryDrawer))
        .shortcut(CMD_OR_CONTROL, 'f', || matched = Some(BrowserShortcut::FindInPage))
        .shortcut(CMD_OR_CONTROL, 'F', || matched = Some(BrowserShortcut::FindInPage))
        .shortcut(CMD_OR_CONTROL, 'u', || matched = Some(BrowserShortcut::ViewSource))
        .shortcut(CMD_OR_CONTROL, 'U', || matched = Some(BrowserShortcut::ViewSource))
        .shortcut(Modifiers::empty(), Key::Named(NamedKey::F11), || {
            matched = Some(BrowserShortcut::ToggleFullscreen);
        })
        .shortcut(Modifiers::empty(), Key::Named(NamedKey::F12), || {
            matched = Some(BrowserShortcut::ToggleDevTools);
        })
        .shortcut(cmd_shift, 'i', || matched = Some(BrowserShortcut::ToggleDevTools))
        .shortcut(cmd_shift, 'I', || matched = Some(BrowserShortcut::ToggleDevTools))
        .shortcut(cmd_shift, 'j', || matched = Some(BrowserShortcut::ToggleDevToolsConsole))
        .shortcut(cmd_shift, 'J', || matched = Some(BrowserShortcut::ToggleDevToolsConsole))
        .shortcut(cmd_shift, 'p', || {
            matched = Some(BrowserShortcut::TogglePasswordsDrawer);
        })
        .shortcut(cmd_shift, 'P', || {
            matched = Some(BrowserShortcut::TogglePasswordsDrawer);
        })
        .shortcut(cmd_shift, 'e', || {
            matched = Some(BrowserShortcut::ToggleExtensionsDrawer);
        })
        .shortcut(cmd_shift, 'E', || {
            matched = Some(BrowserShortcut::ToggleExtensionsDrawer);
        })
        .shortcut(cmd_shift, Key::Named(NamedKey::Delete), || {
            matched = Some(BrowserShortcut::DeleteBrowsingData);
        })
        .shortcut(cmd_shift, Key::Named(NamedKey::Backspace), || {
            matched = Some(BrowserShortcut::DeleteBrowsingData);
        })
        .shortcut(CMD_OR_CONTROL, ',', || {
            matched = Some(BrowserShortcut::ToggleSettingsDrawer);
        })
        .shortcut(CMD_OR_CONTROL, '1', || matched = Some(BrowserShortcut::SwitchTabIndex(0)))
        .shortcut(CMD_OR_CONTROL, '2', || matched = Some(BrowserShortcut::SwitchTabIndex(1)))
        .shortcut(CMD_OR_CONTROL, '3', || matched = Some(BrowserShortcut::SwitchTabIndex(2)))
        .shortcut(CMD_OR_CONTROL, '4', || matched = Some(BrowserShortcut::SwitchTabIndex(3)))
        .shortcut(CMD_OR_CONTROL, '5', || matched = Some(BrowserShortcut::SwitchTabIndex(4)))
        .shortcut(CMD_OR_CONTROL, '6', || matched = Some(BrowserShortcut::SwitchTabIndex(5)))
        .shortcut(CMD_OR_CONTROL, '7', || matched = Some(BrowserShortcut::SwitchTabIndex(6)))
        .shortcut(CMD_OR_CONTROL, '8', || matched = Some(BrowserShortcut::SwitchTabIndex(7)))
        .shortcut(CMD_OR_CONTROL, '9', || matched = Some(BrowserShortcut::SwitchLastTab))
        .shortcut(Modifiers::CONTROL, Key::Named(NamedKey::PageDown), || {
            matched = Some(BrowserShortcut::NextTab);
        })
        .shortcut(Modifiers::CONTROL, Key::Named(NamedKey::PageUp), || {
            matched = Some(BrowserShortcut::PrevTab);
        })
        .shortcut(CMD_OR_CONTROL, 'q', || matched = Some(BrowserShortcut::Quit))
        .shortcut(CMD_OR_CONTROL, 'Q', || matched = Some(BrowserShortcut::Quit));

    // macOS Option+Shift+R produces logical character `‰` instead of `'R'`, so also match
    // on the physical `Code::KeyR` when exact `Alt | Shift` modifiers are held.
    if matched.is_none()
        && key_event.event.modifiers == alt_shift
        && key_event.event.code == Code::KeyR
    {
        matched = Some(BrowserShortcut::OpenReadingMode);
    }

    matched
}

/// Converts winit [`ModifiersState`] to [`keyboard_types::Modifiers`].
pub fn modifiers_from_winit(mods: ModifiersState) -> Modifiers {
    let mut modifiers = Modifiers::empty();
    modifiers.set(Modifiers::CONTROL, mods.control_key());
    modifiers.set(Modifiers::SHIFT, mods.shift_key());
    modifiers.set(Modifiers::ALT, mods.alt_key());
    modifiers.set(Modifiers::META, mods.super_key());
    modifiers
}

/// Converts a winit [`KeyEvent`] and current [`ModifiersState`] to Servo's [`KeyboardEvent`].
pub fn keyboard_event_from_winit(key_event: &KeyEvent, state: ModifiersState) -> KeyboardEvent {
    KeyboardEvent::new_without_event(
        key_state_from_winit(key_event.state),
        key_from_winit(key_event),
        code_from_winit(key_event),
        location_from_winit(key_event.location),
        modifiers_from_winit(state),
        key_event.repeat,
        false,
    )
}

/// Converts a winit mouse button event at webview-relative physical `point` into a Servo [`InputEvent`].
pub fn mouse_button_event_from_winit(
    button: MouseButton,
    state: ElementState,
    point: DevicePoint,
) -> InputEvent {
    let servo_button = match button {
        MouseButton::Left => ServoMouseButton::Primary,
        MouseButton::Right => ServoMouseButton::Secondary,
        MouseButton::Middle => ServoMouseButton::Auxiliary,
        MouseButton::Back => ServoMouseButton::Back,
        MouseButton::Forward => ServoMouseButton::Forward,
        MouseButton::Other(v) => ServoMouseButton::Other(v),
    };
    let action = match state {
        ElementState::Pressed => MouseButtonAction::Down,
        ElementState::Released => MouseButtonAction::Up,
    };
    InputEvent::MouseButton(MouseButtonEvent::new(action, servo_button, point.into()))
}

/// Converts a webview-relative physical mouse position into a Servo [`InputEvent::MouseMove`].
pub fn mouse_move_event(point: DevicePoint) -> InputEvent {
    InputEvent::MouseMove(MouseMoveEvent::new(point.into()))
}

/// Builds a Servo [`InputEvent::MouseLeftViewport`].
pub fn mouse_left_viewport_event() -> InputEvent {
    InputEvent::MouseLeftViewport(MouseLeftViewportEvent::default())
}

/// Converts a winit [`MouseScrollDelta`] into a Servo [`InputEvent::Wheel`].
pub fn wheel_event_from_winit(
    delta: MouseScrollDelta,
    point: DevicePoint,
    modifiers: ModifiersState,
) -> InputEvent {
    let (dx, dy, mode) = match delta {
        MouseScrollDelta::LineDelta(x, y) => (
            (x * LINE_WIDTH) as f64,
            (y * LINE_HEIGHT) as f64,
            WheelMode::DeltaPixel,
        ),
        MouseScrollDelta::PixelDelta(pos) => (pos.x, pos.y, WheelMode::DeltaPixel),
    };
    let wheel_delta = WheelDelta {
        x: dx,
        y: dy,
        z: 0.0,
        mode,
    };
    InputEvent::Wheel(WheelEvent::new(
        wheel_delta,
        point.into(),
        modifiers_from_winit(modifiers),
    ))
}

/// Converts a winit [`Touch`] event into a Servo [`InputEvent::Touch`].
pub fn touch_event_from_winit(touch: &Touch, point: DevicePoint) -> InputEvent {
    let event_type = match touch.phase {
        TouchPhase::Started => TouchEventType::Down,
        TouchPhase::Moved => TouchEventType::Move,
        TouchPhase::Ended => TouchEventType::Up,
        TouchPhase::Cancelled => TouchEventType::Cancel,
    };
    InputEvent::Touch(TouchEvent::new(
        event_type,
        TouchId(touch.id as i32),
        point.into(),
        TouchPointerType::Touch,
    ))
}

fn key_state_from_winit(state: ElementState) -> KeyState {
    match state {
        ElementState::Pressed => KeyState::Down,
        ElementState::Released => KeyState::Up,
    }
}

fn location_from_winit(location: WinitKeyLocation) -> Location {
    match location {
        WinitKeyLocation::Left => Location::Left,
        WinitKeyLocation::Right => Location::Right,
        WinitKeyLocation::Numpad => Location::Numpad,
        WinitKeyLocation::Standard => Location::Standard,
    }
}

#[allow(deprecated)]
fn key_from_winit(key_event: &KeyEvent) -> Key {
    let named_key = match key_event.logical_key {
        WinitKey::Named(nk) => nk,
        WinitKey::Character(ref s) => return Key::Character(s.to_string()),
        WinitKey::Unidentified(_) | WinitKey::Dead(_) => return Key::Named(NamedKey::Unidentified),
    };

    match named_key {
        WinitNamedKey::Alt => Key::Named(NamedKey::Alt),
        WinitNamedKey::AltGraph => Key::Named(NamedKey::AltGraph),
        WinitNamedKey::ArrowDown => Key::Named(NamedKey::ArrowDown),
        WinitNamedKey::ArrowLeft => Key::Named(NamedKey::ArrowLeft),
        WinitNamedKey::ArrowRight => Key::Named(NamedKey::ArrowRight),
        WinitNamedKey::ArrowUp => Key::Named(NamedKey::ArrowUp),
        WinitNamedKey::Backspace => Key::Named(NamedKey::Backspace),
        WinitNamedKey::BrowserBack => Key::Named(NamedKey::BrowserBack),
        WinitNamedKey::BrowserForward => Key::Named(NamedKey::BrowserForward),
        WinitNamedKey::BrowserHome => Key::Named(NamedKey::BrowserHome),
        WinitNamedKey::BrowserRefresh => Key::Named(NamedKey::BrowserRefresh),
        WinitNamedKey::BrowserSearch => Key::Named(NamedKey::BrowserSearch),
        WinitNamedKey::BrowserStop => Key::Named(NamedKey::BrowserStop),
        WinitNamedKey::CapsLock => Key::Named(NamedKey::CapsLock),
        WinitNamedKey::Clear => Key::Named(NamedKey::Clear),
        WinitNamedKey::ContextMenu => Key::Named(NamedKey::ContextMenu),
        WinitNamedKey::Control => Key::Named(NamedKey::Control),
        WinitNamedKey::Copy => Key::Named(NamedKey::Copy),
        WinitNamedKey::Cut => Key::Named(NamedKey::Cut),
        WinitNamedKey::Delete => Key::Named(NamedKey::Delete),
        WinitNamedKey::End => Key::Named(NamedKey::End),
        WinitNamedKey::Enter => Key::Named(NamedKey::Enter),
        WinitNamedKey::Escape => Key::Named(NamedKey::Escape),
        WinitNamedKey::F1 => Key::Named(NamedKey::F1),
        WinitNamedKey::F2 => Key::Named(NamedKey::F2),
        WinitNamedKey::F3 => Key::Named(NamedKey::F3),
        WinitNamedKey::F4 => Key::Named(NamedKey::F4),
        WinitNamedKey::F5 => Key::Named(NamedKey::F5),
        WinitNamedKey::F6 => Key::Named(NamedKey::F6),
        WinitNamedKey::F7 => Key::Named(NamedKey::F7),
        WinitNamedKey::F8 => Key::Named(NamedKey::F8),
        WinitNamedKey::F9 => Key::Named(NamedKey::F9),
        WinitNamedKey::F10 => Key::Named(NamedKey::F10),
        WinitNamedKey::F11 => Key::Named(NamedKey::F11),
        WinitNamedKey::F12 => Key::Named(NamedKey::F12),
        WinitNamedKey::F13 => Key::Named(NamedKey::F13),
        WinitNamedKey::F14 => Key::Named(NamedKey::F14),
        WinitNamedKey::F15 => Key::Named(NamedKey::F15),
        WinitNamedKey::F16 => Key::Named(NamedKey::F16),
        WinitNamedKey::F17 => Key::Named(NamedKey::F17),
        WinitNamedKey::F18 => Key::Named(NamedKey::F18),
        WinitNamedKey::F19 => Key::Named(NamedKey::F19),
        WinitNamedKey::F20 => Key::Named(NamedKey::F20),
        WinitNamedKey::F21 => Key::Named(NamedKey::F21),
        WinitNamedKey::F22 => Key::Named(NamedKey::F22),
        WinitNamedKey::F23 => Key::Named(NamedKey::F23),
        WinitNamedKey::F24 => Key::Named(NamedKey::F24),
        WinitNamedKey::Find => Key::Named(NamedKey::Find),
        WinitNamedKey::Fn => Key::Named(NamedKey::Fn),
        WinitNamedKey::FnLock => Key::Named(NamedKey::FnLock),
        WinitNamedKey::Help => Key::Named(NamedKey::Help),
        WinitNamedKey::Home => Key::Named(NamedKey::Home),
        WinitNamedKey::Insert => Key::Named(NamedKey::Insert),
        WinitNamedKey::MediaPlayPause => Key::Named(NamedKey::MediaPlayPause),
        WinitNamedKey::MediaStop => Key::Named(NamedKey::MediaStop),
        WinitNamedKey::MediaTrackNext => Key::Named(NamedKey::MediaTrackNext),
        WinitNamedKey::MediaTrackPrevious => Key::Named(NamedKey::MediaTrackPrevious),
        WinitNamedKey::Meta | WinitNamedKey::Super => Key::Named(NamedKey::Meta),
        WinitNamedKey::NumLock => Key::Named(NamedKey::NumLock),
        WinitNamedKey::PageDown => Key::Named(NamedKey::PageDown),
        WinitNamedKey::PageUp => Key::Named(NamedKey::PageUp),
        WinitNamedKey::Paste => Key::Named(NamedKey::Paste),
        WinitNamedKey::Pause => Key::Named(NamedKey::Pause),
        WinitNamedKey::PrintScreen => Key::Named(NamedKey::PrintScreen),
        WinitNamedKey::Redo => Key::Named(NamedKey::Redo),
        WinitNamedKey::ScrollLock => Key::Named(NamedKey::ScrollLock),
        WinitNamedKey::Shift => Key::Named(NamedKey::Shift),
        WinitNamedKey::Space => Key::Character(" ".to_string()),
        WinitNamedKey::Tab => Key::Named(NamedKey::Tab),
        WinitNamedKey::Undo => Key::Named(NamedKey::Undo),
        WinitNamedKey::AudioVolumeDown => Key::Named(NamedKey::AudioVolumeDown),
        WinitNamedKey::AudioVolumeMute => Key::Named(NamedKey::AudioVolumeMute),
        WinitNamedKey::AudioVolumeUp => Key::Named(NamedKey::AudioVolumeUp),
        _ => Key::Named(NamedKey::Unidentified),
    }
}

#[allow(deprecated)]
fn code_from_winit(key_event: &KeyEvent) -> Code {
    let key_code = match key_event.physical_key {
        PhysicalKey::Code(code) => code,
        PhysicalKey::Unidentified(_) => return Code::Unidentified,
    };

    match key_code {
        KeyCode::AltLeft => Code::AltLeft,
        KeyCode::AltRight => Code::AltRight,
        KeyCode::ArrowDown => Code::ArrowDown,
        KeyCode::ArrowLeft => Code::ArrowLeft,
        KeyCode::ArrowRight => Code::ArrowRight,
        KeyCode::ArrowUp => Code::ArrowUp,
        KeyCode::Backquote => Code::Backquote,
        KeyCode::Backslash => Code::Backslash,
        KeyCode::Backspace => Code::Backspace,
        KeyCode::BracketLeft => Code::BracketLeft,
        KeyCode::BracketRight => Code::BracketRight,
        KeyCode::CapsLock => Code::CapsLock,
        KeyCode::Comma => Code::Comma,
        KeyCode::ContextMenu => Code::ContextMenu,
        KeyCode::ControlLeft => Code::ControlLeft,
        KeyCode::ControlRight => Code::ControlRight,
        KeyCode::Delete => Code::Delete,
        KeyCode::Digit0 => Code::Digit0,
        KeyCode::Digit1 => Code::Digit1,
        KeyCode::Digit2 => Code::Digit2,
        KeyCode::Digit3 => Code::Digit3,
        KeyCode::Digit4 => Code::Digit4,
        KeyCode::Digit5 => Code::Digit5,
        KeyCode::Digit6 => Code::Digit6,
        KeyCode::Digit7 => Code::Digit7,
        KeyCode::Digit8 => Code::Digit8,
        KeyCode::Digit9 => Code::Digit9,
        KeyCode::End => Code::End,
        KeyCode::Enter => Code::Enter,
        KeyCode::Equal => Code::Equal,
        KeyCode::Escape => Code::Escape,
        KeyCode::F1 => Code::F1,
        KeyCode::F2 => Code::F2,
        KeyCode::F3 => Code::F3,
        KeyCode::F4 => Code::F4,
        KeyCode::F5 => Code::F5,
        KeyCode::F6 => Code::F6,
        KeyCode::F7 => Code::F7,
        KeyCode::F8 => Code::F8,
        KeyCode::F9 => Code::F9,
        KeyCode::F10 => Code::F10,
        KeyCode::F11 => Code::F11,
        KeyCode::F12 => Code::F12,
        KeyCode::Home => Code::Home,
        KeyCode::Insert => Code::Insert,
        KeyCode::KeyA => Code::KeyA,
        KeyCode::KeyB => Code::KeyB,
        KeyCode::KeyC => Code::KeyC,
        KeyCode::KeyD => Code::KeyD,
        KeyCode::KeyE => Code::KeyE,
        KeyCode::KeyF => Code::KeyF,
        KeyCode::KeyG => Code::KeyG,
        KeyCode::KeyH => Code::KeyH,
        KeyCode::KeyI => Code::KeyI,
        KeyCode::KeyJ => Code::KeyJ,
        KeyCode::KeyK => Code::KeyK,
        KeyCode::KeyL => Code::KeyL,
        KeyCode::KeyM => Code::KeyM,
        KeyCode::KeyN => Code::KeyN,
        KeyCode::KeyO => Code::KeyO,
        KeyCode::KeyP => Code::KeyP,
        KeyCode::KeyQ => Code::KeyQ,
        KeyCode::KeyR => Code::KeyR,
        KeyCode::KeyS => Code::KeyS,
        KeyCode::KeyT => Code::KeyT,
        KeyCode::KeyU => Code::KeyU,
        KeyCode::KeyV => Code::KeyV,
        KeyCode::KeyW => Code::KeyW,
        KeyCode::KeyX => Code::KeyX,
        KeyCode::KeyY => Code::KeyY,
        KeyCode::KeyZ => Code::KeyZ,
        KeyCode::Meta => Code::Super,
        KeyCode::Minus => Code::Minus,
        KeyCode::NumLock => Code::NumLock,
        KeyCode::Numpad0 => Code::Numpad0,
        KeyCode::Numpad1 => Code::Numpad1,
        KeyCode::Numpad2 => Code::Numpad2,
        KeyCode::Numpad3 => Code::Numpad3,
        KeyCode::Numpad4 => Code::Numpad4,
        KeyCode::Numpad5 => Code::Numpad5,
        KeyCode::Numpad6 => Code::Numpad6,
        KeyCode::Numpad7 => Code::Numpad7,
        KeyCode::Numpad8 => Code::Numpad8,
        KeyCode::Numpad9 => Code::Numpad9,
        KeyCode::NumpadAdd => Code::NumpadAdd,
        KeyCode::NumpadDecimal => Code::NumpadDecimal,
        KeyCode::NumpadDivide => Code::NumpadDivide,
        KeyCode::NumpadEnter => Code::NumpadEnter,
        KeyCode::NumpadMultiply => Code::NumpadMultiply,
        KeyCode::NumpadSubtract => Code::NumpadSubtract,
        KeyCode::PageDown => Code::PageDown,
        KeyCode::PageUp => Code::PageUp,
        KeyCode::Pause => Code::Pause,
        KeyCode::Period => Code::Period,
        KeyCode::PrintScreen => Code::PrintScreen,
        KeyCode::Quote => Code::Quote,
        KeyCode::ScrollLock => Code::ScrollLock,
        KeyCode::Semicolon => Code::Semicolon,
        KeyCode::ShiftLeft => Code::ShiftLeft,
        KeyCode::ShiftRight => Code::ShiftRight,
        KeyCode::Slash => Code::Slash,
        KeyCode::Space => Code::Space,
        KeyCode::SuperLeft => Code::MetaLeft,
        KeyCode::SuperRight => Code::MetaRight,
        KeyCode::Tab => Code::Tab,
        _ => Code::Unidentified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kb(mods: Modifiers, key: Key) -> KeyboardEvent {
        KeyboardEvent::new_without_event(
            KeyState::Down,
            key,
            Code::Unidentified,
            Location::Standard,
            mods,
            false,
            false,
        )
    }

    #[test]
    fn matches_bookmarks_find_devtools_and_tab_shortcuts() {
        let cmd_shift = CMD_OR_CONTROL | Modifiers::SHIFT;

        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("d".into()))),
            Some(BrowserShortcut::ToggleBookmark)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Character("B".into()))),
            Some(BrowserShortcut::ToggleBookmarksBar)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Character("O".into()))),
            Some(BrowserShortcut::ToggleBookmarksDrawer)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("h".into()))),
            Some(BrowserShortcut::ToggleHistoryDrawer)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("f".into()))),
            Some(BrowserShortcut::FindInPage)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("u".into()))),
            Some(BrowserShortcut::ViewSource)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Character("T".into()))),
            Some(BrowserShortcut::ReopenClosedTab)
        );
        assert_eq!(
            match_browser_shortcut(&kb(Modifiers::empty(), Key::Named(NamedKey::F12))),
            Some(BrowserShortcut::ToggleDevTools)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Character("I".into()))),
            Some(BrowserShortcut::ToggleDevTools)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Character("J".into()))),
            Some(BrowserShortcut::ToggleDevToolsConsole)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("t".into()))),
            Some(BrowserShortcut::NewTab)
        );
        assert_eq!(
            match_browser_shortcut(&kb(Modifiers::empty(), Key::Named(NamedKey::F11))),
            Some(BrowserShortcut::ToggleFullscreen)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Named(NamedKey::Delete))),
            Some(BrowserShortcut::DeleteBrowsingData)
        );
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Named(NamedKey::Backspace))),
            Some(BrowserShortcut::DeleteBrowsingData)
        );
    }

    #[test]
    fn matches_save_print_and_reading_mode_shortcuts() {
        let cmd_shift = CMD_OR_CONTROL | Modifiers::SHIFT;
        let alt_shift = Modifiers::ALT | Modifiers::SHIFT;

        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("s".into()))),
            Some(BrowserShortcut::SavePage)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("S".into()))),
            Some(BrowserShortcut::SavePage)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("p".into()))),
            Some(BrowserShortcut::PrintPage)
        );
        assert_eq!(
            match_browser_shortcut(&kb(CMD_OR_CONTROL, Key::Character("P".into()))),
            Some(BrowserShortcut::PrintPage)
        );
        // Ctrl/Cmd+Shift+P must still open Passwords Drawer (no conflict with PrintPage).
        assert_eq!(
            match_browser_shortcut(&kb(cmd_shift, Key::Character("P".into()))),
            Some(BrowserShortcut::TogglePasswordsDrawer)
        );
        assert_eq!(
            match_browser_shortcut(&kb(alt_shift, Key::Character("r".into()))),
            Some(BrowserShortcut::OpenReadingMode)
        );
        assert_eq!(
            match_browser_shortcut(&kb(alt_shift, Key::Character("R".into()))),
            Some(BrowserShortcut::OpenReadingMode)
        );

        // macOS Option+Shift+R reports logical character "‰" with physical Code::KeyR.
        let mac_option_shift_r = KeyboardEvent::new_without_event(
            KeyState::Down,
            Key::Character("‰".into()),
            Code::KeyR,
            Location::Standard,
            alt_shift,
            false,
            false,
        );
        assert_eq!(
            match_browser_shortcut(&mac_option_shift_r),
            Some(BrowserShortcut::OpenReadingMode)
        );
    }
}
