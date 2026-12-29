//! Headless Servo Integration & Regression Test Suite for Astralis v0.1.11 Fixes.
//!
//! Covers all 5 user-reported v0.1.11 issues end-to-end against live headless Servo WebViews:
//! 1. **Downloads**: `<a download>` DOM reflection, `blob:` download + immediate `URL.revokeObjectURL`
//!    without navigating away, `Content-Disposition: attachment` download without navigating to
//!    `json-viewer.html`, and raw JSON extraction via `build_save_page_script` on direct
//!    `application/json` pages.
//! 2. **Clipboard**: `navigator.clipboard.writeText` (including >100KB JSON), `navigator.clipboard.write`
//!    with `ClipboardItem` + `Blob`, `document.queryCommandSupported('copy')`, and
//!    `document.execCommand('copy')` + `readText()` inside a real click user-gesture handler.
//! 3. **Autofill**: Real production observer `UserScript` + probe + fill JS payloads from
//!    `crates/astralis-browser/src/ui/autofill.rs` against vanilla `<form>` login + submit capture,
//!    React-style overridden `el.value` + `_valueTracker`, nested open Shadow DOM
//!    (`host1 >> shadow >> host2 >> shadow >> input`), 2-step email -> password flow,
//!    hidden/search-bar/OTP/credit-card rejection, and strict `Content-Security-Policy: connect-src 'none'`.
//! 4. **HBO Max Text Input / Caret & Blocked Subframe Hang**:
//!    - Single & nested open Shadow DOM `<input>` and Shadow DOM `<textarea>` focus/caret/typing/blur
//!      pixel-diff verification via real mouse/keyboard input events.
//!    - Floating-label / transparent `::placeholder` (`color: transparent` and `opacity: 0`) dark-mode
//!      caret visibility.
//!    - Light-to-dark focus switch verifying Frame 1 paints a bright white caret on `#111`.
//!    - Blocked tracker `<iframe>` (`googletagmanager.com`) reaching `document.readyState === "complete"`
//!      and firing `window.onload` in `< 3s` under both `204 No Content` and `.cancel()` interception.
//! 5. **Scrollbars**:
//!    - Default headless (`shell_scrollbars_enabled = false`) renders NO scrollbars.
//!    - With `shell_scrollbars_enabled = true`: root document scrollbar rendering vs
//!      `scrollbar-width: none` / non-overflowing, inner `overflow: auto` vs `overflow: hidden` vs
//!      `scrollbar-width: none`, and real mouse track-click & thumb-drag updating `window.scrollY`
//!      and inner container `scrollTop`.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use astralis_security::{BlockDecision, ContentBlocker};
use astralis_web_tests::{SpecHarness, SpecSuiteRunner, TestWebViewDelegate, WebViewOptions};
use http::StatusCode;
use serde_json::{Value as JsonValue, json};
use servo::{
    ClipboardDelegate, DevicePoint, DownloadEvent, DownloadInfo, InputEvent, MouseButton,
    MouseButtonAction, MouseButtonEvent, MouseMoveEvent, RgbaImage, StringRequest,
    UserContentManager, UserScript, WebResourceResponse, WebView,
};

/// Deterministic in-memory [`ClipboardDelegate`] for headless clipboard regression tests.
#[derive(Default)]
struct RecordingClipboardDelegate {
    text: RefCell<String>,
    writes: RefCell<Vec<String>>,
}

impl ClipboardDelegate for RecordingClipboardDelegate {
    fn clear(&self, _webview: WebView) {
        self.text.borrow_mut().clear();
    }

    fn get_text(&self, _webview: WebView, request: StringRequest) {
        request.success(self.text.borrow().clone());
    }

    fn set_text(&self, _webview: WebView, new_contents: String) {
        *self.text.borrow_mut() = new_contents.clone();
        self.writes.borrow_mut().push(new_contents);
    }
}

/// RAII guard that temporarily toggles `servo::prefs::Preferences::shell_scrollbars_enabled`
/// and restores the previous value on drop (even if a test case fails or panics).
struct ScrollbarsPrefGuard {
    previous: bool,
}

impl ScrollbarsPrefGuard {
    fn set(enabled: bool) -> Self {
        let (previous, updated) = {
            let current = servo::prefs::get();
            let prev = current.shell_scrollbars_enabled;
            let mut next = current.clone();
            next.shell_scrollbars_enabled = enabled;
            (prev, next)
        };
        servo::prefs::set(updated);
        Self { previous }
    }
}

impl Drop for ScrollbarsPrefGuard {
    fn drop(&mut self) {
        let restored = {
            let mut next = servo::prefs::get().clone();
            next.shell_scrollbars_enabled = self.previous;
            next
        };
        servo::prefs::set(restored);
    }
}

/// Extracts a `const NAME: &str = r##"..."##;` raw JS payload directly from an Astralis source file
/// so headless tests exercise the exact production browser scripts with zero duplication drift.
fn extract_raw_const_js(rel_path_from_manifest: &str, const_name: &str) -> Result<String, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel_path_from_manifest);
    let src = std::fs::read_to_string(&path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let needle = format!("const {const_name}: &str = r##\"");
    let start_idx = src
        .find(&needle)
        .ok_or_else(|| format!("Could not find `{needle}` in {}", path.display()))?
        + needle.len();
    let rest = &src[start_idx..];
    let end_idx = rest
        .find("\"##;")
        .ok_or_else(|| format!("Could not find closing `\"##;` for `{const_name}`"))?;
    Ok(rest[..end_idx].to_string())
}

/// Extracts the exact production JS body of `build_save_page_script()` from `devtools.rs`.
fn load_production_save_page_script() -> Result<String, String> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../astralis-browser/src/ui/devtools.rs");
    let src = std::fs::read_to_string(&path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let fn_needle = "pub fn build_save_page_script() -> String {";
    let fn_start = src
        .find(fn_needle)
        .ok_or_else(|| format!("Could not find `{fn_needle}` in {}", path.display()))?;
    let after_fn = &src[fn_start..];
    let raw_open = "r#\"";
    let body_start = after_fn
        .find(raw_open)
        .ok_or_else(|| "Could not find opening `r#\"` in build_save_page_script".to_string())?
        + raw_open.len();
    let rest = &after_fn[body_start..];
    let body_end = rest
        .find("\"#")
        .ok_or_else(|| "Could not find closing `\"#` in build_save_page_script".to_string())?;
    Ok(rest[..body_end].to_string())
}

/// Production autofill scripts loaded directly from `crates/astralis-browser/src/ui/autofill.rs`.
struct ProductionAutofillScripts {
    observer_js: String,
    probe_body_js: String,
    fill_body_js: String,
}

impl ProductionAutofillScripts {
    fn load() -> Result<Self, String> {
        const AUTOFILL_RS: &str = "../astralis-browser/src/ui/autofill.rs";
        Ok(Self {
            observer_js: extract_raw_const_js(AUTOFILL_RS, "AUTOFILL_OBSERVER_JS")?,
            probe_body_js: extract_raw_const_js(AUTOFILL_RS, "AUTOFILL_PROBE_FALLBACK_JS")?,
            fill_body_js: extract_raw_const_js(AUTOFILL_RS, "AUTOFILL_FILL_BODY_JS")?,
        })
    }

    fn observer_user_content_manager(&self, harness: &SpecHarness) -> Rc<UserContentManager> {
        let ucm = Rc::new(UserContentManager::new(harness.servo()));
        ucm.add_script(Rc::new(UserScript::new(self.observer_js.clone(), None)));
        ucm
    }

    fn build_probe_script(&self, drain_submit: bool) -> String {
        let drain_lit = if drain_submit { "true" } else { "false" };
        format!(
            "(function(){{\nconst __drain = {drain_lit};\n{}\n}})();",
            self.probe_body_js
        )
    }

    fn build_fill_script(&self, username: &str, password: &str, mode: &str) -> String {
        let safe_js = |s: &str| {
            serde_json::to_string(s)
                .unwrap_or_else(|_| "\"\"".to_string())
                .replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('&', "\\u0026")
                .replace('\u{2028}', "\\u2028")
                .replace('\u{2029}', "\\u2029")
        };
        format!(
            "(function(){{\nconst __u = {};\nconst __p = {};\nconst __mode = {:?};\n{}\n}})();",
            safe_js(username),
            safe_js(password),
            mode,
            self.fill_body_js
        )
    }
}

/// Evaluates a script returning a JSON string (matching `build_autofill_*` / `build_save_page_script`).
fn eval_json_string_payload(
    harness: &SpecHarness,
    webview: &WebView,
    script: &str,
) -> Result<JsonValue, String> {
    let raw = harness.eval_string(webview, script)?;
    serde_json::from_str(&raw)
        .map_err(|e| format!("Failed parsing JSON string payload `{raw}`: {e}"))
}

/// Pixel rectangle `(x0, y0, x1, y1)` clamped to image bounds.
#[derive(Clone, Copy, Debug)]
struct PixelRect {
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
}

impl PixelRect {
    fn from_dom_rect_inset(val: &JsonValue, inset: f64, img: &RgbaImage) -> Result<Self, String> {
        let x = val["x"]
            .as_f64()
            .ok_or_else(|| format!("missing rect.x in {val}"))?;
        let y = val["y"]
            .as_f64()
            .ok_or_else(|| format!("missing rect.y in {val}"))?;
        let w = val["w"]
            .as_f64()
            .ok_or_else(|| format!("missing rect.w in {val}"))?;
        let h = val["h"]
            .as_f64()
            .ok_or_else(|| format!("missing rect.h in {val}"))?;
        let x0 = (x + inset).max(0.0).floor() as u32;
        let y0 = (y + inset).max(0.0).floor() as u32;
        let x1 = ((x + w - inset).ceil().max(0.0) as u32).min(img.width());
        let y1 = ((y + h - inset).ceil().max(0.0) as u32).min(img.height());
        if x1 <= x0 || y1 <= y0 {
            return Err(format!(
                "degenerate interior rect ({x0},{y0})..({x1},{y1}) from {val}"
            ));
        }
        Ok(Self { x0, y0, x1, y1 })
    }
}

/// Counts pixels inside `rect` whose RGB values differ by more than `channel_tol` between `a` and `b`.
fn diff_pixels_in_rect(a: &RgbaImage, b: &RgbaImage, rect: PixelRect, channel_tol: u8) -> usize {
    let mut count = 0usize;
    let x1 = rect.x1.min(a.width()).min(b.width());
    let y1 = rect.y1.min(a.height()).min(b.height());
    for y in rect.y0..y1 {
        for x in rect.x0..x1 {
            let pa = a.get_pixel(x, y).0;
            let pb = b.get_pixel(x, y).0;
            if pa[0].abs_diff(pb[0]) > channel_tol
                || pa[1].abs_diff(pb[1]) > channel_tol
                || pa[2].abs_diff(pb[2]) > channel_tol
            {
                count += 1;
            }
        }
    }
    count
}

/// Counts bright pixels (`r >= min_luma && g >= min_luma && b >= min_luma`) inside `rect`.
fn count_bright_pixels(img: &RgbaImage, rect: PixelRect, min_luma: u8) -> usize {
    let mut count = 0usize;
    let x1 = rect.x1.min(img.width());
    let y1 = rect.y1.min(img.height());
    for y in rect.y0..y1 {
        for x in rect.x0..x1 {
            let p = img.get_pixel(x, y).0;
            if p[0] >= min_luma && p[1] >= min_luma && p[2] >= min_luma {
                count += 1;
            }
        }
    }
    count
}

/// Counts pixels inside `rect` that are NOT pure white (`[255, 255, 255]`, within tolerance `tol`).
fn count_non_white_pixels(img: &RgbaImage, rect: PixelRect, tol: u8) -> usize {
    let mut count = 0usize;
    let x1 = rect.x1.min(img.width());
    let y1 = rect.y1.min(img.height());
    for y in rect.y0..y1 {
        for x in rect.x0..x1 {
            let p = img.get_pixel(x, y).0;
            if 255u8.saturating_sub(p[0]) > tol
                || 255u8.saturating_sub(p[1]) > tol
                || 255u8.saturating_sub(p[2]) > tol
            {
                count += 1;
            }
        }
    }
    count
}

/// Waits briefly for a fresh frame notification plus `requestAnimationFrame` ticks (~32ms total,
/// well inside Servo's 600ms caret blink interval) so layout and WebRender commit deterministically,
/// then captures a screenshot.
fn flush_raf_and_screenshot(
    harness: &SpecHarness,
    webview: &WebView,
    delegate: &TestWebViewDelegate,
) -> Result<RgbaImage, String> {
    let _ = harness.spin_until(Duration::from_millis(200), || {
        delegate.new_frame_ready.get()
    });
    let _ = harness.eval_async_js(
        webview,
        "await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))); return true;",
    )?;
    harness.take_screenshot(webview)
}

type CompletedDownload = (DownloadInfo, Vec<u8>, Result<(), String>);

/// Waits for a completed download sequence (`Started` + `Data`* + `Finished`) in `delegate`
/// and returns `(DownloadInfo, downloaded_bytes, finish_result)`.
fn wait_for_completed_download(
    harness: &SpecHarness,
    delegate: &TestWebViewDelegate,
) -> Result<CompletedDownload, String> {
    harness
        .spin_until(Duration::from_secs(10), || {
            delegate
                .download_events
                .borrow()
                .iter()
                .any(|(_, ev)| matches!(ev, DownloadEvent::Finished(_)))
        })
        .map_err(|e| format!("Timed out waiting for DownloadEvent::Finished: {e}"))?;

    let events = delegate.download_events.borrow();
    let mut started_info: Option<DownloadInfo> = None;
    let mut target_id = None;
    let mut body = Vec::new();
    let mut finished: Option<Result<(), String>> = None;

    for (id, ev) in events.iter() {
        match ev {
            DownloadEvent::Started(info) if target_id.is_none() => {
                target_id = Some(*id);
                started_info = Some(info.clone());
            }
            DownloadEvent::Data(chunk) if Some(*id) == target_id => {
                body.extend_from_slice(chunk);
            }
            DownloadEvent::Finished(res) if target_id.is_none() || Some(*id) == target_id => {
                finished = Some(res.clone());
                break;
            }
            _ => {}
        }
    }

    let info = started_info
        .ok_or_else(|| "Download completed without emitting DownloadEvent::Started".to_string())?;
    let fin =
        finished.ok_or_else(|| "Download did not emit DownloadEvent::Finished".to_string())?;
    Ok((info, body, fin))
}

#[test]
fn v0111_regressions_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("v0111_regressions");

    // =========================================================================
    // ISSUE 1: DOWNLOADS
    // =========================================================================
    suite.run("downloads_anchor_attr_blob_revoke_and_content_disposition", || {
        let metrics_json = r#"{"metrics":{"fps":60,"p95_ms":12.4,"suite":"v0111"}}"#;
        let metrics_url = harness.server().register_route(
            "/v0111/attachment-metrics",
            StatusCode::OK,
            "application/json; charset=utf-8",
            vec![(
                "Content-Disposition".to_string(),
                "attachment; filename=\"metrics.json\"".to_string(),
            )],
            metrics_json.as_bytes().to_vec(),
        );

        let page_html = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Downloads Regression Test</title></head>
<body>
  <div id="origin-marker">Downloads Host Page</div>
  <a id="metrics-link" href="{path}">Download Metrics</a>
</body>
</html>"#,
            path = metrics_url.path()
        );

        let (view, delegate) = harness.load_html_with_delegate(&page_html)?;
        let initial_url = harness.eval_string(&view, "window.location.href")?;

        // 1A. HTMLAnchorElement.download presence & attribute reflection.
        let attr_check = harness.eval_json(
            &view,
            r#"
            const a = document.createElement('a');
            const hasProp = 'download' in a;
            a.download = 'report.json';
            return {
              hasProp,
              propVal: a.download,
              attrVal: a.getAttribute('download'),
            };
            "#,
        )?;
        assert_eq!(
            attr_check["hasProp"], true,
            "'download' in document.createElement('a') must be true"
        );
        assert_eq!(attr_check["propVal"], "report.json");
        assert_eq!(attr_check["attrVal"], "report.json");

        // 1B. <a download="speedometer-3-..." href="blob:..."> with immediate URL.revokeObjectURL().
        let expected_blob_filename = "speedometer-3-2026-12-29T06:20:00.123Z.json";
        let expected_blob_json =
            r#"{"benchmark":"Speedometer3","score":42.5,"timestamp":"2026-12-29T06:20:00.123Z"}"#;
        delegate.download_events.borrow_mut().clear();

        harness.eval_js(
            &view,
            &format!(
                r#"(() => {{
                  const payload = {payload:?};
                  const blob = new Blob([payload], {{ type: 'application/json' }});
                  const blobUrl = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.download = {fname:?};
                  a.href = blobUrl;
                  a.click();
                  URL.revokeObjectURL(blobUrl);
                  return true;
                }})()"#,
                payload = expected_blob_json,
                fname = expected_blob_filename,
            ),
        )?;

        let (blob_info, blob_bytes, blob_fin) = wait_for_completed_download(&harness, &delegate)?;
        harness.spin_for(Duration::from_millis(120));

        assert_eq!(
            blob_fin,
            Ok(()),
            "blob download must finish cleanly even after immediate URL.revokeObjectURL()"
        );
        assert_eq!(
            blob_info.suggested_filename.as_deref(),
            Some(expected_blob_filename),
            "suggested_filename must honor <a download>"
        );
        assert_eq!(
            String::from_utf8_lossy(&blob_bytes),
            expected_blob_json,
            "downloaded blob bytes must match original JSON payload"
        );

        let after_blob_state = harness.eval_json(
            &view,
            r#"return {
              href: window.location.href,
              hasMarker: Boolean(document.getElementById('origin-marker')),
              hasRawView: Boolean(document.getElementById('raw-view')),
            };"#,
        )?;
        assert_eq!(
            after_blob_state["href"], initial_url,
            "blob <a download> click must NOT navigate away from original page"
        );
        assert_eq!(after_blob_state["hasMarker"], true);
        assert_eq!(
            after_blob_state["hasRawView"], false,
            "blob <a download> click must NOT open json-viewer.html"
        );

        // 1C. Clicking server link returning Content-Disposition: attachment + application/json.
        delegate.download_events.borrow_mut().clear();
        harness.eval_js(
            &view,
            "document.getElementById('metrics-link').click(); true",
        )?;

        let (cd_info, cd_bytes, cd_fin) = wait_for_completed_download(&harness, &delegate)?;
        harness.spin_for(Duration::from_millis(120));

        assert_eq!(
            cd_fin,
            Ok(()),
            "Content-Disposition: attachment download must finish cleanly"
        );
        assert_eq!(
            cd_info.suggested_filename.as_deref(),
            Some("metrics.json"),
            "suggested_filename must parse Content-Disposition filename"
        );
        assert_eq!(
            String::from_utf8_lossy(&cd_bytes),
            metrics_json,
            "downloaded attachment bytes must match server JSON body"
        );

        let after_cd_state = harness.eval_json(
            &view,
            r#"return {
              href: window.location.href,
              hasMarker: Boolean(document.getElementById('origin-marker')),
              hasRawView: Boolean(document.getElementById('raw-view')),
            };"#,
        )?;
        assert_eq!(
            after_cd_state["href"], initial_url,
            "Content-Disposition: attachment click must keep window.location.href on original page"
        );
        assert_eq!(after_cd_state["hasMarker"], true);
        assert_eq!(
            after_cd_state["hasRawView"], false,
            "Content-Disposition: attachment must NOT navigate to json-viewer.html"
        );

        Ok(())
    });

    suite.run("downloads_direct_json_save_page_extracts_raw_json", || {
        let save_page_script = load_production_save_page_script()?;
        let expected_obj = json!({
            "report": "astralis-v0111",
            "checks": 5,
            "passed": true,
            "tags": ["downloads", "json-viewer"]
        });
        let json_url = harness.server().register_route(
            "/v0111/direct-report.json",
            StatusCode::OK,
            "application/json; charset=utf-8",
            Vec::new(),
            expected_obj.to_string().into_bytes(),
        );

        // Directly navigate to the application/json URL (renders Servo's built-in json-viewer.html).
        let json_view = harness.load_url(json_url)?;
        let has_raw_view = harness.eval_bool(
            &json_view,
            "document.contentType.toLowerCase().startsWith('application/json') && \
             Boolean(document.getElementById('raw-view'))",
        )?;
        assert!(
            has_raw_view,
            "Direct navigation to application/json must render Servo's json-viewer with #raw-view"
        );

        let snap = eval_json_string_payload(&harness, &json_view, &save_page_script)?;
        assert_eq!(
            snap["isRawDownload"], true,
            "Save Page As on application/json must report isRawDownload == true, got {snap}"
        );
        assert_eq!(snap["extension"], "json");
        assert_eq!(snap["contentType"], "application/json");
        let extracted = snap["content"]
            .as_str()
            .ok_or_else(|| format!("expected string content in save-page snapshot, got {snap}"))?;
        assert!(
            !extracted.contains("<html") && !extracted.contains("<div id=\"toolbar\">"),
            "Save Page As must extract raw JSON, NOT json-viewer HTML markup: {extracted}"
        );
        let parsed_extracted: JsonValue = serde_json::from_str(extracted)
            .map_err(|e| format!("extracted JSON did not parse cleanly (`{extracted}`): {e}"))?;
        assert_eq!(parsed_extracted, expected_obj);
        drop(json_view);

        // Contrast: normal HTML page still extracts HTML with isRawDownload == false.
        let html_view = harness.load_html(
            "<!DOCTYPE html><html><head><title>Plain HTML</title></head><body><p>Hello</p></body></html>",
        )?;
        let html_snap = eval_json_string_payload(&harness, &html_view, &save_page_script)?;
        assert_eq!(html_snap["isRawDownload"], false);
        assert_eq!(html_snap["extension"], "html");
        assert!(
            html_snap["content"]
                .as_str()
                .is_some_and(|s| s.contains("<html") && s.contains("Hello")),
            "HTML Save Page As must extract document HTML, got {html_snap}"
        );
        Ok(())
    });

    // =========================================================================
    // ISSUE 2: CLIPBOARD
    // =========================================================================
    suite.run("clipboard_async_write_text_write_item_and_exec_command_copy", || {
        let clipboard = Rc::new(RecordingClipboardDelegate::default());
        let page_url = harness.server().register_html(
            "/v0111/clipboard-test",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Clipboard Test</title></head>
<body style="margin:0;padding:0;">
  <input id="copy-src" type="text" value="astralis-exec-copy-payload"
         style="position:fixed;left:40px;top:24px;width:280px;height:36px;">
  <button id="copy-btn" type="button"
          style="position:fixed;left:40px;top:100px;width:160px;height:48px;">
    Copy Selection
  </button>
  <script>
    window.__copyResult = { done: false, execOk: false, readText: null, readErr: null };
    document.getElementById('copy-btn').addEventListener('click', async () => {
      const src = document.getElementById('copy-src');
      src.focus();
      src.select();
      const execOk = document.execCommand('copy');
      let readText = null;
      let readErr = null;
      try {
        readText = await navigator.clipboard.readText();
      } catch (e) {
        readErr = e && e.name ? e.name : String(e);
      }
      window.__copyResult = { done: true, execOk, readText, readErr };
    });
  </script>
</body>
</html>"#,
        );

        let (view, delegate) = harness.open_webview(
            WebViewOptions::new(page_url).clipboard_delegate(clipboard.clone()),
        )?;
        harness.wait_for_frame(&view, &delegate)?;

        // 2A. API surface + 100KB JSON writeText() + ClipboardItem write() + pre-gesture execCommand('copy').
        let async_res = harness.eval_async_json(
            &view,
            r#"
            const surface = {
              hasWriteText: typeof navigator.clipboard.writeText === 'function',
              hasWrite: typeof navigator.clipboard.write === 'function',
              hasClipboardItem: typeof ClipboardItem === 'function',
              queryCopySupported: document.queryCommandSupported('copy'),
            };

            // Build >100KB JSON payload simulating Speedometer 3 JSON export copy.
            const entries = [];
            for (let i = 0; i < 1600; i++) {
              entries.push({
                id: i,
                metric: `suite-iteration-${i}`,
                value: Number((i * 1.375).toFixed(3)),
                pad: '0123456789abcdef0123456789abcdef',
              });
            }
            const largeJson = JSON.stringify({ benchmark: 'speedometer-3', entries });
            await navigator.clipboard.writeText(largeJson);

            // Verify ClipboardItem with text/plain Blob resolves cleanly.
            const textItem = new ClipboardItem({
              'text/plain': new Blob(['hello-clipboard'], { type: 'text/plain' }),
            });
            await navigator.clipboard.write([textItem]);

            // Verify ClipboardItem with application/json Blob resolves cleanly.
            const jsonItem = new ClipboardItem({
              'application/json': new Blob(['{"clipboard":"json-ok"}'], { type: 'application/json' }),
            });
            await navigator.clipboard.write([jsonItem]);

            // Without transient user activation, execCommand('copy') must return false.
            const src = document.getElementById('copy-src');
            src.focus();
            src.select();
            const execWithoutGesture = document.execCommand('copy');

            return {
              surface,
              largeJsonLen: largeJson.length,
              largeJsonHead: largeJson.slice(0, 64),
              largeJsonTail: largeJson.slice(-64),
              execWithoutGesture,
            };
            "#,
        )?;

        assert_eq!(async_res["surface"]["hasWriteText"], true);
        assert_eq!(async_res["surface"]["hasWrite"], true);
        assert_eq!(async_res["surface"]["hasClipboardItem"], true);
        assert_eq!(async_res["surface"]["queryCopySupported"], true);

        let large_len = async_res["largeJsonLen"].as_u64().unwrap() as usize;
        assert!(
            large_len >= 100_000,
            "expected >100KB JSON clipboard test payload, got {large_len} bytes"
        );
        assert_eq!(
            async_res["execWithoutGesture"], false,
            "execCommand('copy') without user activation must be rejected"
        );

        // Wait for all 3 async clipboard writes to flush through embedder channel.
        harness
            .spin_until(Duration::from_secs(5), || {
                clipboard.writes.borrow().len() >= 3
            })
            .map_err(|e| {
                format!(
                    "expected 3 clipboard writes, got {}: {e}",
                    clipboard.writes.borrow().len()
                )
            })?;
        {
            let writes = clipboard.writes.borrow();
            assert_eq!(
                writes[0].len(),
                large_len,
                "100KB+ writeText payload must reach ClipboardDelegate intact"
            );
            assert_eq!(&writes[0][..64], async_res["largeJsonHead"].as_str().unwrap());
            assert_eq!(
                &writes[0][writes[0].len() - 64..],
                async_res["largeJsonTail"].as_str().unwrap()
            );
            assert_eq!(writes[1], "hello-clipboard");
            assert_eq!(writes[2], r#"{"clipboard":"json-ok"}"#);
        }

        // 2B. Real click user gesture -> document.execCommand('copy') + navigator.clipboard.readText().
        harness.click_at(&view, &delegate, 120.0, 124.0)?;
        harness
            .spin_until(Duration::from_secs(5), || {
                harness
                    .eval_bool(&view, "Boolean(window.__copyResult && window.__copyResult.done)")
                    .unwrap_or(false)
            })
            .map_err(|e| format!("click copy handler did not finish: {e}"))?;

        let copy_res = harness.eval_json(&view, "return window.__copyResult;")?;
        assert_eq!(
            copy_res["execOk"], true,
            "document.execCommand('copy') inside click user-gesture handler must return true, got {copy_res}"
        );
        assert!(
            copy_res["readErr"].is_null(),
            "navigator.clipboard.readText() inside click gesture must not error, got {copy_res}"
        );
        assert_eq!(
            copy_res["readText"], "astralis-exec-copy-payload",
            "readText() after execCommand('copy') must return copied text"
        );
        assert_eq!(
            clipboard.text.borrow().as_str(),
            "astralis-exec-copy-payload"
        );

        Ok(())
    });

    // =========================================================================
    // ISSUE 3: AUTOFILL
    // =========================================================================
    let autofill = ProductionAutofillScripts::load().expect("load production autofill JS");

    suite.run("autofill_vanilla_form_and_submit_capture", || {
        let page_url = harness.server().register_html(
            "/v0111/autofill-vanilla",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Vanilla Login</title></head>
<body>
  <form id="login-form">
    <input id="email" type="email" name="email" autocomplete="username" style="width:240px;height:34px;">
    <input id="pw" type="password" name="password" autocomplete="current-password" style="width:240px;height:34px;">
    <button id="submit-btn" type="submit">Sign In</button>
  </form>
  <script>
    window.__events = { input: 0, change: 0 };
    for (const id of ['email', 'pw']) {
      const el = document.getElementById(id);
      el.addEventListener('input', () => { window.__events.input++; });
      el.addEventListener('change', () => { window.__events.change++; });
    }
    document.getElementById('login-form').addEventListener('submit', (e) => {
      e.preventDefault();
    });
  </script>
</body>
</html>"#,
        );

        let ucm = autofill.observer_user_content_manager(&harness);
        let (view, _del) =
            harness.open_webview(WebViewOptions::new(page_url).user_content_manager(ucm))?;

        let observer_active = harness.eval_bool(
            &view,
            "Boolean(globalThis.__astralisAutofill && globalThis.__astralisAutofill.v === 1)",
        )?;
        assert!(observer_active, "autofill observer UserScript must be active");

        let probe_initial =
            eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
        assert_eq!(probe_initial["formMode"], "login");
        assert_eq!(probe_initial["hasUsername"], true);
        assert_eq!(probe_initial["hasPassword"], true);
        assert_eq!(probe_initial["focusedKind"], "none");

        // Focusing password field reports focusedKind == "password" and a valid CSS bounding box.
        harness.eval_js(&view, "document.getElementById('pw').focus(); true")?;
        let probe_focused =
            eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
        assert_eq!(probe_focused["focusedKind"], "password");
        assert!(
            probe_focused["focusedRectCss"]["width"].as_f64().unwrap_or(0.0) >= 200.0,
            "expected valid focusedRectCss for password input, got {probe_focused}"
        );

        // Fill credentials and verify DOM values + dispatched input/change events.
        let fill_outcome = eval_json_string_payload(
            &harness,
            &view,
            &autofill.build_fill_script("alice@astralis.test", "S3cr3t!Pass", "auto"),
        )?;
        assert_eq!(fill_outcome["ok"], true);
        assert_eq!(fill_outcome["filledUsername"], true);
        assert_eq!(fill_outcome["filledPassword"], true);
        assert_eq!(fill_outcome["formMode"], "login");

        let dom_state = harness.eval_json(
            &view,
            r#"return {
              email: document.getElementById('email').value,
              pw: document.getElementById('pw').value,
              events: window.__events,
            };"#,
        )?;
        assert_eq!(dom_state["email"], "alice@astralis.test");
        assert_eq!(dom_state["pw"], "S3cr3t!Pass");
        assert!(dom_state["events"]["input"].as_u64().unwrap() >= 2);
        assert!(dom_state["events"]["change"].as_u64().unwrap() >= 2);

        // Trigger submit event and verify non-drain probe leaves pendingSubmit hidden (incognito-safe),
        // drain probe returns exact credentials once, and second drain returns null.
        harness.eval_js(
            &view,
            "document.getElementById('login-form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); true",
        )?;
        let no_drain =
            eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
        assert!(
            no_drain["pendingSubmit"].is_null(),
            "probe(false) must NOT drain submitted credentials"
        );
        let drained =
            eval_json_string_payload(&harness, &view, &autofill.build_probe_script(true))?;
        assert_eq!(drained["pendingSubmit"]["username"], "alice@astralis.test");
        assert_eq!(drained["pendingSubmit"]["password"], "S3cr3t!Pass");
        assert_eq!(drained["pendingSubmit"]["step"], "login");

        let drained_again =
            eval_json_string_payload(&harness, &view, &autofill.build_probe_script(true))?;
        assert!(
            drained_again["pendingSubmit"].is_null(),
            "pendingSubmit must be cleared after draining once"
        );
        Ok(())
    });

    suite.run("autofill_react_controlled_inputs_and_value_tracker", || {
        let page_url = harness.server().register_html(
            "/v0111/autofill-react",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>React Controlled Login</title></head>
<body>
  <form id="react-form">
    <input id="r-user" type="email" autocomplete="username" style="width:240px;height:34px;">
    <input id="r-pass" type="password" autocomplete="current-password" style="width:240px;height:34px;">
  </form>
  <script>
    window.__reactState = { user: '', pass: '', inputCount: 0, changeCount: 0 };
    const nativeDesc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');

    function mountReactControlled(el, key) {
      let trackerVal = '';
      el._valueTracker = {
        getValue: () => trackerVal,
        setValue: (v) => { trackerVal = String(v); },
      };
      // Mimic React's instance own-property override of `el.value`.
      Object.defineProperty(el, 'value', {
        configurable: true,
        get() { return nativeDesc.get.call(this); },
        set(v) {
          trackerVal = String(v);
          nativeDesc.set.call(this, v);
        },
      });
      el.addEventListener('input', () => {
        window.__reactState.inputCount++;
        const current = nativeDesc.get.call(el);
        // React ignores input events when `_valueTracker.getValue() === current`!
        if (el._valueTracker.getValue() !== current) {
          el._valueTracker.setValue(current);
          window.__reactState[key] = current;
        }
      });
      el.addEventListener('change', () => {
        window.__reactState.changeCount++;
      });
    }

    mountReactControlled(document.getElementById('r-user'), 'user');
    mountReactControlled(document.getElementById('r-pass'), 'pass');
  </script>
</body>
</html>"#,
        );

        let ucm = autofill.observer_user_content_manager(&harness);
        let (view, _del) =
            harness.open_webview(WebViewOptions::new(page_url).user_content_manager(ucm))?;

        let fill_res = eval_json_string_payload(
            &harness,
            &view,
            &autofill.build_fill_script("react.user@example.com", "ReactControlled#99", "auto"),
        )?;
        assert_eq!(fill_res["ok"], true);
        assert_eq!(fill_res["filledUsername"], true);
        assert_eq!(fill_res["filledPassword"], true);

        let state = harness.eval_json(&view, "return window.__reactState;")?;
        assert_eq!(
            state["user"], "react.user@example.com",
            "React _valueTracker controlled username state must update via native setter: {state}"
        );
        assert_eq!(
            state["pass"], "ReactControlled#99",
            "React _valueTracker controlled password state must update via native setter: {state}"
        );
        assert!(state["inputCount"].as_u64().unwrap() >= 2);
        assert!(state["changeCount"].as_u64().unwrap() >= 2);
        Ok(())
    });

    suite.run("autofill_nested_shadow_dom_two_step_rejections_and_strict_csp", || {
        // 3A. Nested open Shadow DOM (host1 >> shadow >> host2 >> shadow >> input).
        let shadow_url = harness.server().register_html(
            "/v0111/autofill-nested-shadow",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Nested Shadow Login</title></head>
<body>
  <div id="host1"></div>
  <script>
    window.__composedInputs = 0;
    document.addEventListener('input', () => { window.__composedInputs++; });
    const h1 = document.getElementById('host1');
    const s1 = h1.attachShadow({ mode: 'open' });
    const h2 = document.createElement('div');
    h2.id = 'host2';
    s1.appendChild(h2);
    const s2 = h2.attachShadow({ mode: 'open' });
    s2.innerHTML = `
      <div class="card">
        <input id="su" type="email" autocomplete="username" style="width:220px;height:34px;">
        <input id="sp" type="password" autocomplete="current-password" style="width:220px;height:34px;">
      </div>
    `;
    window.__su = s2.getElementById('su');
    window.__sp = s2.getElementById('sp');
  </script>
</body>
</html>"#,
        );
        {
            let ucm = autofill.observer_user_content_manager(&harness);
            let (view, _del) =
                harness.open_webview(WebViewOptions::new(shadow_url).user_content_manager(ucm))?;

            harness.eval_js(&view, "window.__su.focus(); true")?;
            let probe =
                eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
            assert_eq!(probe["formMode"], "login");
            assert_eq!(probe["hasUsername"], true);
            assert_eq!(probe["hasPassword"], true);
            assert_eq!(
                probe["focusedKind"], "username",
                "deepActiveElement must resolve nested Shadow DOM focused input"
            );

            let fill = eval_json_string_payload(
                &harness,
                &view,
                &autofill.build_fill_script("shadow@hbo.test", "ShadowPass!77", "auto"),
            )?;
            assert_eq!(fill["ok"], true);
            assert_eq!(fill["filledUsername"], true);
            assert_eq!(fill["filledPassword"], true);

            let vals = harness.eval_json(
                &view,
                "return { u: window.__su.value, p: window.__sp.value, composedInputs: window.__composedInputs };",
            )?;
            assert_eq!(vals["u"], "shadow@hbo.test");
            assert_eq!(vals["p"], "ShadowPass!77");
            assert!(
                vals["composedInputs"].as_u64().unwrap() >= 2,
                "composed: true input events must bubble out of nested Shadow DOM"
            );
        }

        // 3B. 2-step email -> password login flow.
        let two_step_url = harness.server().register_html(
            "/v0111/autofill-two-step",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>2-Step Login</title></head>
<body>
  <div id="stage">
    <input id="step1-email" type="email" name="identifier" autocomplete="username" style="width:240px;height:34px;">
    <button id="next-btn" type="button">Next</button>
  </div>
  <script>
    document.getElementById('next-btn').addEventListener('click', () => {
      document.getElementById('stage').innerHTML =
        '<input id="step2-pass" type="password" autocomplete="current-password" style="width:240px;height:34px;">' +
        '<button id="signin-btn" type="submit">Sign In</button>';
    });
  </script>
</body>
</html>"#,
        );
        {
            let ucm = autofill.observer_user_content_manager(&harness);
            let (view, _del) =
                harness.open_webview(WebViewOptions::new(two_step_url).user_content_manager(ucm))?;

            let step1_probe =
                eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
            assert_eq!(step1_probe["formMode"], "username-step");
            assert_eq!(step1_probe["hasUsername"], true);
            assert_eq!(step1_probe["hasPassword"], false);

            let step1_fill = eval_json_string_payload(
                &harness,
                &view,
                &autofill.build_fill_script("twostep@astralis.test", "Step2Secret!42", "auto"),
            )?;
            assert_eq!(step1_fill["ok"], true);
            assert_eq!(step1_fill["filledUsername"], true);
            assert_eq!(step1_fill["filledPassword"], false);
            assert_eq!(
                harness.eval_string(&view, "document.getElementById('step1-email').value")?,
                "twostep@astralis.test"
            );

            // Click Next -> observer capture-phase click listener stages Step-1 username,
            // then page swaps DOM to Step-2 password-only form.
            harness.eval_js(&view, "document.getElementById('next-btn').click(); true")?;

            let step2_probe =
                eval_json_string_payload(&harness, &view, &autofill.build_probe_script(true))?;
            assert_eq!(step2_probe["formMode"], "password-step");
            assert_eq!(step2_probe["hasUsername"], false);
            assert_eq!(step2_probe["hasPassword"], true);
            assert_eq!(
                step2_probe["pendingSubmit"]["username"], "twostep@astralis.test",
                "Step-1 Next click must stage username for 2-step flow: {step2_probe}"
            );
            assert_eq!(step2_probe["pendingSubmit"]["step"], "username-step");

            let step2_fill = eval_json_string_payload(
                &harness,
                &view,
                &autofill.build_fill_script("twostep@astralis.test", "Step2Secret!42", "auto"),
            )?;
            assert_eq!(step2_fill["ok"], true);
            assert_eq!(step2_fill["filledUsername"], false);
            assert_eq!(step2_fill["filledPassword"], true);
            assert_eq!(
                harness.eval_string(&view, "document.getElementById('step2-pass').value")?,
                "Step2Secret!42"
            );
        }

        // 3C. Hidden / honeypot / search-bar / OTP / credit-card rejection.
        let reject_url = harness.server().register_html(
            "/v0111/autofill-rejections",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Non-Login Rejection</title></head>
<body>
  <input id="q-search" type="search" name="q" placeholder="Search site" style="width:200px;height:30px;">
  <input id="q-role" type="text" role="searchbox" placeholder="Filter" style="width:200px;height:30px;">
  <input id="q-otp" type="text" name="otp_code" autocomplete="one-time-code" style="width:200px;height:30px;">
  <input id="q-cc" type="text" name="card" autocomplete="cc-number" style="width:200px;height:30px;">
  <input id="h-none" type="email" name="hidden_email" style="display:none;width:200px;height:30px;">
  <input id="h-vis" type="password" name="hidden_pass" style="visibility:hidden;width:200px;height:30px;">
  <input id="h-op" type="password" name="zero_op_pass" style="opacity:0;width:200px;height:30px;">
  <input id="h-ro" type="password" name="ro_pass" readonly style="width:200px;height:30px;">
  <input id="h-dis" type="password" name="dis_pass" disabled style="width:200px;height:30px;">
</body>
</html>"#,
        );
        {
            let ucm = autofill.observer_user_content_manager(&harness);
            let (view, _del) =
                harness.open_webview(WebViewOptions::new(reject_url).user_content_manager(ucm))?;

            let probe =
                eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
            assert_eq!(probe["formMode"], "none", "non-login/hidden page must classify as none: {probe}");
            assert_eq!(probe["hasUsername"], false);
            assert_eq!(probe["hasPassword"], false);

            let fill = eval_json_string_payload(
                &harness,
                &view,
                &autofill.build_fill_script("victim@example.com", "TopSecret!", "auto"),
            )?;
            assert_eq!(fill["ok"], false);
            assert_eq!(fill["filledUsername"], false);
            assert_eq!(fill["filledPassword"], false);

            let any_mutated = harness.eval_bool(
                &view,
                "Array.from(document.querySelectorAll('input')).some((el) => el.value !== '')",
            )?;
            assert!(
                !any_mutated,
                "autofill MUST NOT write credentials into search, OTP, credit-card, or hidden inputs"
            );
        }

        // 3D. Strict Content-Security-Policy: connect-src 'none' page.
        let strict_csp_url = harness.server().register_route(
            "/v0111/autofill-strict-csp",
            StatusCode::OK,
            "text/html; charset=utf-8",
            vec![(
                "Content-Security-Policy".to_string(),
                "connect-src 'none'".to_string(),
            )],
            br#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Strict CSP Login</title></head>
<body>
  <form id="csp-form">
    <input id="csp-u" type="email" autocomplete="username" style="width:220px;height:34px;">
    <input id="csp-p" type="password" autocomplete="current-password" style="width:220px;height:34px;">
  </form>
</body>
</html>"#
                .to_vec(),
        );
        {
            let ucm = autofill.observer_user_content_manager(&harness);
            let (view, _del) = harness
                .open_webview(WebViewOptions::new(strict_csp_url).user_content_manager(ucm))?;

            // Confirm `connect-src 'none'` is actively enforced by Servo on this page.
            let fetch_blocked = harness.eval_async_json(
                &view,
                r#"
                try {
                  await fetch('/api/echo');
                  return { blocked: false };
                } catch (_err) {
                  return { blocked: true };
                }
                "#,
            )?;
            assert_eq!(
                fetch_blocked["blocked"], true,
                "expected connect-src 'none' to block page fetch()"
            );

            // Track CSP violations during autofill probe + fill — must be ZERO.
            harness.eval_js(
                &view,
                "window.__autofillCspViolations = 0; \
                 document.addEventListener('securitypolicyviolation', () => { window.__autofillCspViolations++; }); \
                 true",
            )?;

            let probe =
                eval_json_string_payload(&harness, &view, &autofill.build_probe_script(false))?;
            assert_eq!(probe["formMode"], "login");
            let fill = eval_json_string_payload(
                &harness,
                &view,
                &autofill.build_fill_script("csp@astralis.test", "CspSafe#123", "auto"),
            )?;
            assert_eq!(fill["ok"], true);
            assert_eq!(fill["filledUsername"], true);
            assert_eq!(fill["filledPassword"], true);
            assert_eq!(
                harness.eval_string(&view, "document.getElementById('csp-u').value")?,
                "csp@astralis.test"
            );
            assert_eq!(
                harness.eval_string(&view, "document.getElementById('csp-p').value")?,
                "CspSafe#123"
            );
            assert_eq!(
                harness.eval_f64(&view, "window.__autofillCspViolations")? as u64,
                0,
                "autofill must make zero network calls and trigger zero CSP violations"
            );
        }

        Ok(())
    });

    // =========================================================================
    // ISSUE 4A & 4B: HBO MAX TEXT INPUT / CARET & BLOCKED SUBFRAME HANG
    // =========================================================================
    suite.run("caret_shadow_dom_nested_input_and_textarea_typing", || {
        let page_url = harness.server().register_html(
            "/v0111/shadow-caret",
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Shadow DOM Caret & Typing</title>
  <style>
    html, body { margin: 0; padding: 0; background: #e8e8e8; }
    #blur-btn {
      position: fixed; left: 560px; top: 480px; width: 140px; height: 44px;
      outline: none;
    }
  </style>
</head>
<body>
  <div id="host-single" style="position:fixed;left:40px;top:30px;"></div>
  <div id="host-outer" style="position:fixed;left:40px;top:110px;"></div>
  <div id="host-ta" style="position:fixed;left:40px;top:200px;"></div>
  <button id="blur-btn" type="button">Blur</button>
  <script>
    const sharedCss = `
      input, textarea {
        outline: none !important;
        box-shadow: none !important;
        appearance: none;
        border: 1px solid #444;
        background: #ffffff;
        color: #000000;
        caret-color: #000000;
        font-family: sans-serif;
        font-size: 20px;
        line-height: 28px;
        padding: 8px 10px;
        margin: 0;
        width: 280px;
        box-sizing: border-box;
        display: block;
      }
      input { height: 46px; }
      textarea { height: 84px; resize: none; overflow: hidden; }
    `;

    // 1. Single open Shadow DOM <input>
    const sSingle = document.getElementById('host-single').attachShadow({ mode: 'open' });
    sSingle.innerHTML = `<style>${sharedCss}</style><input id="in-single" type="text">`;
    window.__singleInput = sSingle.getElementById('in-single');

    // 2. Nested open Shadow DOM (host-outer >> shadow >> host-inner >> shadow >> input)
    const sOuter = document.getElementById('host-outer').attachShadow({ mode: 'open' });
    const innerHost = document.createElement('div');
    innerHost.id = 'host-inner';
    sOuter.appendChild(innerHost);
    const sInner = innerHost.attachShadow({ mode: 'open' });
    sInner.innerHTML = `<style>${sharedCss}</style><input id="in-nested" type="text">`;
    window.__nestedInput = sInner.getElementById('in-nested');

    // 3. Open Shadow DOM <textarea>
    const sTa = document.getElementById('host-ta').attachShadow({ mode: 'open' });
    sTa.innerHTML = `<style>${sharedCss}</style><textarea id="ta-shadow"></textarea>`;
    window.__shadowTextarea = sTa.getElementById('ta-shadow');
  </script>
</body>
</html>"#,
        );

        let (view, delegate) = harness.open_webview(WebViewOptions::new(page_url))?;
        harness.wait_for_frame(&view, &delegate)?;

        let cases = [
            ("single_shadow_input", "window.__singleInput"),
            ("nested_shadow_input", "window.__nestedInput"),
            ("shadow_textarea", "window.__shadowTextarea"),
        ];

        for (label, js_ref) in cases {
            let rect_json = harness.eval_json(
                &view,
                &format!(
                    "const r = {js_ref}.getBoundingClientRect(); \
                     return {{ x: r.left, y: r.top, w: r.width, h: r.height }};"
                ),
            )?;
            let cx = (rect_json["x"].as_f64().unwrap() + rect_json["w"].as_f64().unwrap() * 0.5)
                as f32;
            let cy = (rect_json["y"].as_f64().unwrap() + rect_json["h"].as_f64().unwrap() * 0.5)
                as f32;

            let before_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
            let interior = PixelRect::from_dom_rect_inset(&rect_json, 4.0, &before_img)?;
            assert_eq!(
                count_non_white_pixels(&before_img, interior, 5),
                0,
                "{label}: interior must start clean white before focus"
            );

            // Real mouse click focuses the Shadow DOM text control and paints the caret.
            delegate.new_frame_ready.set(false);
            harness.click_at(&view, &delegate, cx, cy)?;
            let focus_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
            let focus_px = diff_pixels_in_rect(&before_img, &focus_img, interior, 12);
            assert!(
                focus_px > 0,
                "{label}: expected visible caret pixels on focus (focus_px={focus_px})"
            );

            // Real keyboard events type "hello" and render glyphs + advanced caret.
            delegate.new_frame_ready.set(false);
            harness.type_text(&view, &delegate, "hello")?;
            let typed_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
            let dom_val = harness.eval_string(&view, &format!("{js_ref}.value"))?;
            assert_eq!(
                dom_val, "hello",
                "{label}: real keyboard typing into Shadow DOM control must populate .value"
            );
            let typed_px = diff_pixels_in_rect(&before_img, &typed_img, interior, 12);
            assert!(
                typed_px > focus_px * 2,
                "{label}: expected visible rendered text + caret (typed_px={typed_px}, focus_px={focus_px})"
            );

            // Blur via real click on #blur-btn clears caret while keeping rendered text.
            delegate.new_frame_ready.set(false);
            harness.click_at(&view, &delegate, 630.0, 502.0)?;
            let blur_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
            let blur_px = diff_pixels_in_rect(&typed_img, &blur_img, interior, 12);
            assert!(
                blur_px > 0,
                "{label}: expected caret to clear on blur (blur_px={blur_px})"
            );
            let text_still_visible = diff_pixels_in_rect(&before_img, &blur_img, interior, 12);
            assert!(
                text_still_visible > focus_px,
                "{label}: typed text must remain rendered after blur (text_px={text_still_visible}, focus_px={focus_px})"
            );
        }

        Ok(())
    });

    suite.run("caret_transparent_placeholder_dark_mode_and_light_to_dark_switch", || {
        let page_url = harness.server().register_html(
            "/v0111/dark-caret-and-placeholder",
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Dark Caret & Transparent Placeholder</title>
  <style>
    html, body { margin: 0; padding: 0; background: #222; }
    input {
      outline: none !important;
      box-shadow: none !important;
      appearance: none;
      border: 1px solid #555;
      font-family: sans-serif;
      font-size: 20px;
      line-height: 28px;
      padding: 8px 10px;
      width: 280px;
      height: 46px;
      box-sizing: border-box;
      position: fixed;
      left: 40px;
    }
    #ph-transparent { top: 30px; background: #111; color: #fff; }
    #ph-transparent::placeholder { color: transparent; }

    #ph-opacity { top: 100px; background: #111; color: #fff; }
    #ph-opacity::placeholder { opacity: 0; }

    #light-input { top: 200px; background: #fff; color: #000; }
    #dark-input { top: 270px; background: #111; color: #fff; }
  </style>
</head>
<body>
  <input id="ph-transparent" type="text" placeholder="Email">
  <input id="ph-opacity" type="text" placeholder="Email">
  <input id="light-input" type="text">
  <input id="dark-input" type="text">
</body>
</html>"#,
        );

        let (view, delegate) = harness.open_webview(WebViewOptions::new(page_url))?;
        harness.wait_for_frame(&view, &delegate)?;
        let before_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;

        let get_rect = |id: &str| -> Result<(JsonValue, PixelRect, f32, f32), String> {
            let r = harness.eval_json(
                &view,
                &format!(
                    "const r = document.getElementById({id:?}).getBoundingClientRect(); \
                     return {{ x: r.left, y: r.top, w: r.width, h: r.height }};"
                ),
            )?;
            let interior = PixelRect::from_dom_rect_inset(&r, 4.0, &before_img)?;
            let cx = (r["x"].as_f64().unwrap() + r["w"].as_f64().unwrap() * 0.5) as f32;
            let cy = (r["y"].as_f64().unwrap() + r["h"].as_f64().unwrap() * 0.5) as f32;
            Ok((r, interior, cx, cy))
        };

        // 4A-1. Floating-label transparent ::placeholder (color: transparent AND opacity: 0).
        for id in ["ph-transparent", "ph-opacity"] {
            let (_, interior, cx, cy) = get_rect(id)?;
            assert_eq!(
                count_bright_pixels(&before_img, interior, 180),
                0,
                "{id}: dark input with hidden placeholder must have 0 bright pixels before focus"
            );
            delegate.new_frame_ready.set(false);
            harness.click_at(&view, &delegate, cx, cy)?;
            let focus_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
            let focus_px = diff_pixels_in_rect(&before_img, &focus_img, interior, 12);
            let bright_px = count_bright_pixels(&focus_img, interior, 180);
            assert!(
                focus_px > 0 && bright_px > 0,
                "{id}: focusing dark input with invisible ::placeholder must paint a bright caret \
                 (focus_px={focus_px}, bright_px={bright_px})"
            );
        }

        // 4A-2. Light-to-dark focus switch: Frame 1 on dark input must paint bright white caret,
        // NOT stale black caret from the previously focused light input!
        let (_, light_interior, light_cx, light_cy) = get_rect("light-input")?;
        let (_, dark_interior, dark_cx, dark_cy) = get_rect("dark-input")?;

        delegate.new_frame_ready.set(false);
        harness.click_at(&view, &delegate, light_cx, light_cy)?;
        let light_focus_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
        let light_caret_px = diff_pixels_in_rect(&before_img, &light_focus_img, light_interior, 12);
        assert!(
            light_caret_px > 0,
            "light-input must paint dark caret before switching to dark-input (px={light_caret_px})"
        );
        assert_eq!(
            count_bright_pixels(&light_focus_img, dark_interior, 180),
            0,
            "dark-input must have 0 bright pixels before gaining focus"
        );

        // Immediately switch focus from light input -> dark input and inspect Frame 1
        // well before any 600ms blink tick can mask a stale black WebRender property!
        let switch_start = Instant::now();
        delegate.new_frame_ready.set(false);
        harness.click_at(&view, &delegate, dark_cx, dark_cy)?;
        let dark_frame1_img = flush_raf_and_screenshot(&harness, &view, &delegate)?;
        let switch_elapsed = switch_start.elapsed();
        let dark_diff_px = diff_pixels_in_rect(&before_img, &dark_frame1_img, dark_interior, 12);
        let dark_bright_px = count_bright_pixels(&dark_frame1_img, dark_interior, 180);
        assert!(
            dark_diff_px > 0 && dark_bright_px > 0,
            "light-to-dark focus switch must paint a bright white caret on Frame 1 \
             (elapsed={switch_elapsed:?}, diff_px={dark_diff_px}, bright_px={dark_bright_px})"
        );

        Ok(())
    });

    suite.run("blocked_tracker_iframe_completes_load_without_hang", || {
        // Subcase A: Astralis `block_web_resource_load` behavior (204 No Content + finish for blocked iframe).
        let blocker_204 = Arc::new(ContentBlocker::with_default_rules());
        let gtm_url = url::Url::parse("https://www.googletagmanager.com/ns.html?id=GTM-TEST")
            .expect("valid GTM URL");
        assert!(
            matches!(
                blocker_204.should_block(&gtm_url, None),
                BlockDecision::Block { .. }
            ),
            "ContentBlocker default rules must block googletagmanager.com offline"
        );

        let page_204 = harness.server().register_html(
            "/v0111/blocked-gtm-204",
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Blocked GTM Iframe (204)</title>
  <script>
    window.__onloadFired = false;
    window.addEventListener('load', () => { window.__onloadFired = true; });
  </script>
</head>
<body>
  <iframe src="https://www.googletagmanager.com/ns.html?id=GTM-TEST" width="0" height="0"></iframe>
  <p>Host content</p>
</body>
</html>"#,
        );

        let blocker_clone = blocker_204.clone();
        let delegate_204 = Rc::new(TestWebViewDelegate::with_resource_interceptor(Rc::new(
            move |_webview, load| {
                let req = load.request();
                let req_url = req.url.as_url().clone();
                if !req.is_for_main_frame {
                    let page_origin = req.referrer_url.as_ref().map(|u| u.as_url().clone());
                    if matches!(
                        blocker_clone.should_block(&req_url, page_origin.as_ref()),
                        BlockDecision::Block { .. }
                    ) {
                        load.intercept(
                            WebResourceResponse::new(req_url).status_code(StatusCode::NO_CONTENT),
                        )
                        .finish();
                    }
                }
            },
        )));

        let start_204 = Instant::now();
        let (view_204, _del_204) = harness.open_webview_with_timeout(
            WebViewOptions::new(page_204).delegate(delegate_204),
            Duration::from_secs(3),
        )?;
        let elapsed_204 = start_204.elapsed();
        assert!(
            elapsed_204 < Duration::from_secs(3),
            "Blocked GTM iframe page must finish load in <3s, took {elapsed_204:?}"
        );
        assert!(
            blocker_204.blocked_count() >= 1,
            "ContentBlocker must have intercepted the googletagmanager.com iframe"
        );
        let state_204 = harness.eval_json(
            &view_204,
            "return { readyState: document.readyState, onloadFired: window.__onloadFired === true };",
        )?;
        assert_eq!(state_204["readyState"], "complete");
        assert_eq!(state_204["onloadFired"], true);
        drop(view_204);

        // Subcase B: Servo engine-level RC-1 fix (`.cancel()` on blocked iframe still clears load_blocker).
        let blocker_cancel = Arc::new(ContentBlocker::with_default_rules());
        let page_cancel = harness.server().register_html(
            "/v0111/blocked-gtm-cancel",
            r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Blocked GTM Iframe (Cancel)</title>
  <script>
    window.__onloadFired = false;
    window.addEventListener('load', () => { window.__onloadFired = true; });
  </script>
</head>
<body>
  <iframe src="https://www.googletagmanager.com/ns.html?id=GTM-CANCEL" width="0" height="0"></iframe>
  <p>Host content</p>
</body>
</html>"#,
        );

        let blocker_cancel_clone = blocker_cancel.clone();
        let delegate_cancel = Rc::new(TestWebViewDelegate::with_resource_interceptor(Rc::new(
            move |_webview, load| {
                let req = load.request();
                let req_url = req.url.as_url().clone();
                if !req.is_for_main_frame {
                    let page_origin = req.referrer_url.as_ref().map(|u| u.as_url().clone());
                    if matches!(
                        blocker_cancel_clone.should_block(&req_url, page_origin.as_ref()),
                        BlockDecision::Block { .. }
                    ) {
                        load.intercept(WebResourceResponse::new(req_url)).cancel();
                    }
                }
            },
        )));

        let start_cancel = Instant::now();
        let (view_cancel, _del_cancel) = harness.open_webview_with_timeout(
            WebViewOptions::new(page_cancel).delegate(delegate_cancel),
            Duration::from_secs(3),
        )?;
        let elapsed_cancel = start_cancel.elapsed();
        assert!(
            elapsed_cancel < Duration::from_secs(3),
            "Cancelled GTM iframe page must finish load in <3s, took {elapsed_cancel:?}"
        );
        assert!(blocker_cancel.blocked_count() >= 1);
        let state_cancel = harness.eval_json(
            &view_cancel,
            "return { readyState: document.readyState, onloadFired: window.__onloadFired === true };",
        )?;
        assert_eq!(state_cancel["readyState"], "complete");
        assert_eq!(state_cancel["onloadFired"], true);

        Ok(())
    });

    // =========================================================================
    // ISSUE 5: SCROLLBARS
    // =========================================================================
    suite.run("scrollbars_disabled_by_default_in_headless", || {
        assert!(
            !servo::prefs::get().shell_scrollbars_enabled,
            "shell_scrollbars_enabled MUST default to false in headless mode to preserve visual tests"
        );

        let (view, delegate) = harness.load_html_with_delegate(
            r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>html, body { margin: 0; padding: 0; background: #ffffff; }</style></head>
<body><div style="height: 2400px; background: #ffffff;"></div></body>
</html>"#,
        )?;
        harness.wait_for_frame(&view, &delegate)?;
        let img = harness.take_screenshot(&view)?;
        let right_strip = PixelRect {
            x0: 780,
            y0: 0,
            x1: 800,
            y1: 600,
        };
        let non_white = count_non_white_pixels(&img, right_strip, 2);
        assert_eq!(
            non_white, 0,
            "Default headless (shell_scrollbars_enabled=false) must NOT render scrollbar pixels, found {non_white}"
        );
        Ok(())
    });

    suite.run("scrollbars_enabled_rendering_containers_and_mouse_interaction", || {
        let _guard = ScrollbarsPrefGuard::set(true);
        assert!(servo::prefs::get().shell_scrollbars_enabled);

        let right_strip = PixelRect {
            x0: 784,
            y0: 0,
            x1: 800,
            y1: 600,
        };

        // 5A. Root document with scrollbar-width: none -> 0 scrollbar pixels.
        let img_sb_none = {
            let (view, delegate) = harness.load_html_with_delegate(
                r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>
  html { scrollbar-width: none; }
  html, body { margin: 0; padding: 0; background: #ffffff; }
</style></head>
<body><div style="height: 2400px; background: #ffffff;"></div></body>
</html>"#,
            )?;
            harness.wait_for_frame(&view, &delegate)?;
            harness.take_screenshot(&view)?
        };
        harness.spin_for(Duration::from_millis(16));
        assert_eq!(
            count_non_white_pixels(&img_sb_none, right_strip, 2),
            0,
            "root document with scrollbar-width: none must NOT paint scrollbar pixels"
        );

        // 5B. Non-overflowing root document -> 0 scrollbar pixels.
        let img_no_overflow = {
            let (view, delegate) = harness.load_html_with_delegate(
                r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>
  html, body { margin: 0; padding: 0; background: #ffffff; }
</style></head>
<body><div style="height: 200px; background: #ffffff;"></div></body>
</html>"#,
            )?;
            harness.wait_for_frame(&view, &delegate)?;
            harness.take_screenshot(&view)?
        };
        harness.spin_for(Duration::from_millis(16));
        assert_eq!(
            count_non_white_pixels(&img_no_overflow, right_strip, 2),
            0,
            "non-overflowing root document must NOT paint scrollbar pixels"
        );

        // 5C. Overflowing root document renders visible thumb AND supports track click + thumb drag.
        {
            let (view, delegate) = harness.load_html_with_delegate(
                r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>
  html, body { margin: 0; padding: 0; background: #ffffff; }
</style></head>
<body><div style="height: 2400px; background: #ffffff;"></div></body>
</html>"#,
            )?;
            harness.wait_for_frame(&view, &delegate)?;
            let img_overflow = harness.take_screenshot(&view)?;

            let diff_vs_none = diff_pixels_in_rect(&img_overflow, &img_sb_none, right_strip, 8);
            let diff_vs_short =
                diff_pixels_in_rect(&img_overflow, &img_no_overflow, right_strip, 8);
            assert!(
                diff_vs_none > 100,
                "overflowing root must paint visible vertical scrollbar thumb vs scrollbar-width: none \
                 (diff_px={diff_vs_none})"
            );
            assert!(
                diff_vs_short > 100,
                "overflowing root must paint visible vertical scrollbar thumb vs non-overflowing page \
                 (diff_px={diff_vs_short})"
            );

            // Track click below initial thumb (thumb spans y ~ [2..151], hit strip x ~ [786..800]).
            harness.click_at(&view, &delegate, 794.0, 420.0)?;
            harness
                .spin_until(Duration::from_secs(3), || {
                    harness
                        .eval_f64(&view, "window.scrollY")
                        .is_ok_and(|y| y > 50.0)
                })
                .map_err(|e| format!("root scrollbar track click did not update window.scrollY: {e}"))?;
            let scroll_after_click = harness.eval_f64(&view, "window.scrollY")?;
            assert!(
                scroll_after_click > 50.0,
                "expected window.scrollY > 50 after track click, got {scroll_after_click}"
            );

            // Reset to top and verify thumb drag scrolls root viewport.
            harness.eval_js(&view, "window.scrollTo(0, 0); true")?;
            harness.wait_for_frame(&view, &delegate)?;
            let drag_start = DevicePoint::new(794.0, 60.0).into();
            let drag_end = DevicePoint::new(794.0, 260.0).into();
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseMove(MouseMoveEvent::new(drag_start)),
            )?;
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseButton(MouseButtonEvent::new(
                    MouseButtonAction::Down,
                    MouseButton::Primary,
                    drag_start,
                )),
            )?;
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseMove(MouseMoveEvent::new(drag_end)),
            )?;
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseButton(MouseButtonEvent::new(
                    MouseButtonAction::Up,
                    MouseButton::Primary,
                    drag_end,
                )),
            )?;
            harness
                .spin_until(Duration::from_secs(3), || {
                    harness
                        .eval_f64(&view, "window.scrollY")
                        .is_ok_and(|y| y > 150.0)
                })
                .map_err(|e| format!("root scrollbar thumb drag did not update window.scrollY: {e}"))?;
        }
        harness.spin_for(Duration::from_millis(16));

        // 5D. Inner containers: overflow: auto renders thumb & scrolls via mouse,
        // while overflow: hidden and scrollbar-width: none render NO thumb pixels.
        {
            let (view, delegate) = harness.load_html_with_delegate(
                r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>
  html, body { margin: 0; padding: 0; overflow: hidden; background: #ffffff; }
  .box {
    position: fixed;
    top: 40px;
    width: 200px;
    height: 200px;
    background: #ffffff;
  }
  .tall { height: 1200px; background: #ffffff; }
  #box-auto   { left: 20px;  overflow: auto; }
  #box-hidden { left: 260px; overflow: hidden; }
  #box-none   { left: 500px; overflow: auto; scrollbar-width: none; }
</style></head>
<body>
  <div id="box-auto" class="box"><div class="tall"></div></div>
  <div id="box-hidden" class="box"><div class="tall"></div></div>
  <div id="box-none" class="box"><div class="tall"></div></div>
</body>
</html>"#,
            )?;
            harness.wait_for_frame(&view, &delegate)?;
            let img = harness.take_screenshot(&view)?;

            let auto_edge = PixelRect {
                x0: 206,
                y0: 40,
                x1: 220,
                y1: 240,
            };
            let hidden_edge = PixelRect {
                x0: 446,
                y0: 40,
                x1: 460,
                y1: 240,
            };
            let none_edge = PixelRect {
                x0: 686,
                y0: 40,
                x1: 700,
                y1: 240,
            };

            let auto_px = count_non_white_pixels(&img, auto_edge, 8);
            let hidden_px = count_non_white_pixels(&img, hidden_edge, 2);
            let none_px = count_non_white_pixels(&img, none_edge, 2);
            assert!(
                auto_px > 30,
                "overflow: auto inner container must render visible scrollbar thumb pixels (px={auto_px})"
            );
            assert_eq!(
                hidden_px, 0,
                "overflow: hidden inner container must NOT render scrollbar pixels (px={hidden_px})"
            );
            assert_eq!(
                none_px, 0,
                "scrollbar-width: none inner container must NOT render scrollbar pixels (px={none_px})"
            );

            // Track click below thumb inside #box-auto (thumb spans y ~ [42..75], hit strip x ~ [206..220]).
            harness.click_at(&view, &delegate, 214.0, 180.0)?;
            harness
                .spin_until(Duration::from_secs(3), || {
                    harness
                        .eval_f64(&view, "document.getElementById('box-auto').scrollTop")
                        .is_ok_and(|y| y > 30.0)
                })
                .map_err(|e| {
                    format!("inner overflow: auto track click did not update scrollTop: {e}")
                })?;

            // Reset inner container to top and verify thumb drag updates el.scrollTop.
            harness.eval_js(&view, "document.getElementById('box-auto').scrollTop = 0; true")?;
            harness.wait_for_frame(&view, &delegate)?;
            let inner_drag_start = DevicePoint::new(214.0, 56.0).into();
            let inner_drag_end = DevicePoint::new(214.0, 145.0).into();
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseMove(MouseMoveEvent::new(inner_drag_start)),
            )?;
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseButton(MouseButtonEvent::new(
                    MouseButtonAction::Down,
                    MouseButton::Primary,
                    inner_drag_start,
                )),
            )?;
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseMove(MouseMoveEvent::new(inner_drag_end)),
            )?;
            harness.send_input_event(
                &view,
                &delegate,
                InputEvent::MouseButton(MouseButtonEvent::new(
                    MouseButtonAction::Up,
                    MouseButton::Primary,
                    inner_drag_end,
                )),
            )?;
            harness
                .spin_until(Duration::from_secs(3), || {
                    harness
                        .eval_f64(&view, "document.getElementById('box-auto').scrollTop")
                        .is_ok_and(|y| y > 100.0)
                })
                .map_err(|e| {
                    format!("inner overflow: auto thumb drag did not update scrollTop: {e}")
                })?;
        }

        Ok(())
    });

    suite.finish();
}
