//! Headless Servo Integration & Regression Test Suite for Astralis v0.1.14 Fixes.
//!
//! Covers all v0.1.14 BrowserBench (JetStream 3.0 & MotionMark 1.3.2) correctness and
//! rendering optimization invariants end-to-end against live headless Servo WebViews:
//! 1. **`background-clip: text` / `-webkit-background-clip: text`**:
//!    - Verifies `CSS.supports(...)` and computed value reporting.
//!    - Verifies gradient text renders colored glyph pixels while leaving surrounding padding
//!      inside the element unclipped-box-free (no solid background leak).
//! 2. **COOP/COEP `crossOriginIsolated`, `SharedArrayBuffer`, `Atomics`, Shared Wasm & Workers**:
//!    - Verifies `Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Embedder-Policy: require-corp`
//!      enables `crossOriginIsolated === true`, `SharedArrayBuffer`, `Atomics`, shared
//!      `WebAssembly.Memory`, `about:blank` iframe inheritance, and Worker `SharedArrayBuffer`
//!      roundtrips.
//! 3. **Vendored Stylo Fixes**:
//!    - Verifies `color-scheme: normal` resolves `CanvasText` to dark text on white `Canvas`.
//!    - Verifies multi-animation `paused -> running` advances animation indices `>= 1`.
//!    - Verifies canceling a CSS animation clears stale animated `background-color`.
//! 4. **SVG & Canvas 2D Fixes**:
//!    - Verifies `SVGSVGElement.createSVGTransform()`, `SVGGradientElement.gradientTransform.baseVal.initialize(...)`
//!      and GC-stress safety across `SVGTransformList::sync_anim_peer`.
//!    - Verifies SVG descendant `transform` mutations repaint pixels in their new location.
//!    - Verifies external `<svg><use href="...#id">` and `ctx.drawImage(svgImg)` paint real pixels.
//! 5. **Canvas 2D Readback Cache & WebRender `DynamicProperties` Fast Path**:
//!    - Verifies full-viewport `fillRect` clears prior content, repeated `getImageData` hits the
//!      cache consistently, and subsequent `fillRect` invalidates the cache.
//!    - Verifies `transform` + `opacity` + `background-color` mutations update both
//!      `getBoundingClientRect()` and rendered pixels accurately.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, WebViewOptions};
use http::StatusCode;
use servo::RgbaImage;

fn count_matching_pixels(
    img: &RgbaImage,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    pred: impl Fn([u8; 4]) -> bool,
) -> usize {
    let max_x = x1.min(img.width());
    let max_y = y1.min(img.height());
    let mut count = 0usize;
    for y in y0.min(max_y)..max_y {
        for x in x0.min(max_x)..max_x {
            if pred(img.get_pixel(x, y).0) {
                count += 1;
            }
        }
    }
    count
}

pub fn run(harness: &SpecHarness) {
    let mut suite = SpecSuiteRunner::new("v0114_regressions");

    // =========================================================================
    // 1. background-clip: text / -webkit-background-clip: text
    // =========================================================================
    suite.run("background_clip_text_renders_gradient_text_without_box_fill", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body {
    margin: 0;
    padding: 0;
    background: #ffffff;
  }
  #clip-box {
    position: absolute;
    left: 20px;
    top: 20px;
    width: 460px;
    height: 180px;
    padding: 16px;
    box-sizing: border-box;
    font: 900 72px/1 sans-serif;
    background: linear-gradient(90deg, rgb(220, 20, 20), rgb(20, 60, 220));
    -webkit-background-clip: text;
    background-clip: text;
    -webkit-text-fill-color: transparent;
    color: transparent;
  }
</style>
</head>
<body>
  <div id="clip-box">MMMM</div>
</body>
</html>"#;

        let (view, delegate) = harness.load_html_with_delegate(html)?;
        let res = harness.eval_json(
            &view,
            r#"
            const el = document.getElementById('clip-box');
            const cs = getComputedStyle(el);
            return {
              supportsStd: CSS.supports('background-clip', 'text'),
              supportsWebkit: CSS.supports('-webkit-background-clip', 'text'),
              computedClip: cs.backgroundClip,
            };
            "#,
        )?;
        assert_eq!(res["supportsStd"], true, "CSS.supports(background-clip: text) failed: {res}");
        assert_eq!(
            res["supportsWebkit"], true,
            "CSS.supports(-webkit-background-clip: text) failed: {res}"
        );
        assert_eq!(
            res["computedClip"], "text",
            "Computed backgroundClip must be 'text', got {res}"
        );

        harness.wait_for_frame(&view, &delegate)?;
        let img = harness.take_screenshot(&view)?;

        // Glyph region inside `#clip-box` (x=36..360, y=36..120) must contain non-white colored pixels.
        let colored_glyph_pixels = count_matching_pixels(&img, 36, 36, 360, 120, |[r, g, b, _]| {
            (r > 120 || b > 120) && (r.abs_diff(g) > 40 || b.abs_diff(g) > 40)
        });
        assert!(
            colored_glyph_pixels >= 100,
            "Expected >= 100 gradient-colored glyph pixels for background-clip: text, found {colored_glyph_pixels}"
        );

        // Empty bottom-right interior of `#clip-box` (x=360..460, y=135..185) must stay white
        // (no unclipped background rectangle painted across the whole box).
        let leaked_box_pixels = count_matching_pixels(&img, 360, 135, 460, 185, |[r, g, b, _]| {
            r < 240 || g < 240 || b < 240
        });
        assert_eq!(
            leaked_box_pixels, 0,
            "background-clip: text must NOT leak background fill into empty box area, found {leaked_box_pixels} non-white pixels"
        );
        Ok(())
    });

    // =========================================================================
    // 2. COOP/COEP crossOriginIsolated, SharedArrayBuffer, Wasm Shared & Workers
    // =========================================================================
    suite.run("coop_coep_enables_cross_origin_isolated_sab_wasm_shared_and_worker", || {
        let coi_headers = vec![
            (
                "Cross-Origin-Opener-Policy".to_string(),
                "same-origin".to_string(),
            ),
            (
                "Cross-Origin-Embedder-Policy".to_string(),
                "require-corp".to_string(),
            ),
            (
                "Cross-Origin-Resource-Policy".to_string(),
                "same-origin".to_string(),
            ),
        ];

        let worker_js = r#"
self.onmessage = (ev) => {
  const sab = ev.data;
  const view = new Int32Array(sab);
  const before = Atomics.load(view, 0);
  Atomics.store(view, 0, before + 35);
  self.postMessage({
    workerCoi: self.crossOriginIsolated === true,
    before,
    after: Atomics.load(view, 0),
  });
};
"#;
        let _worker_url = harness.server().register_route(
            "/v0114/coi-worker.js",
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            coi_headers.clone(),
            worker_js.as_bytes().to_vec(),
        );

        let page_html = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>COI Regression</title></head>
<body>
  <iframe id="blank-frame" src="about:blank"></iframe>
</body>
</html>"#;
        let page_url = harness.server().register_route(
            "/v0114/coi-page.html",
            StatusCode::OK,
            "text/html; charset=utf-8",
            coi_headers,
            page_html.as_bytes().to_vec(),
        );

        let view = harness.load_url_with_options(WebViewOptions::new(page_url))?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const blankFrame = document.getElementById('blank-frame');
            const sab = new SharedArrayBuffer(64);
            const i32 = new Int32Array(sab);
            Atomics.store(i32, 0, 7);

            const wasmMem = new WebAssembly.Memory({ initial: 1, maximum: 2, shared: true });
            const wasmBufIsSab = wasmMem.buffer instanceof SharedArrayBuffer;

            const workerResult = await new Promise((resolve, reject) => {
              const w = new Worker('/v0114/coi-worker.js');
              const timer = setTimeout(() => {
                w.terminate();
                reject(new Error('worker timeout'));
              }, 8000);
              w.onmessage = (e) => {
                clearTimeout(timer);
                w.terminate();
                resolve(e.data);
              };
              w.onerror = (e) => {
                clearTimeout(timer);
                w.terminate();
                reject(new Error('worker error: ' + (e.message || String(e))));
              };
              w.postMessage(sab);
            });

            return {
              coi: self.crossOriginIsolated,
              hasSab: typeof SharedArrayBuffer === 'function',
              hasAtomics: typeof Atomics === 'object',
              blankFrameCoi: blankFrame.contentWindow.crossOriginIsolated,
              wasmBufIsSab,
              workerCoi: workerResult.workerCoi,
              workerBefore: workerResult.before,
              workerAfter: workerResult.after,
              mainReadAfter: Atomics.load(i32, 0),
            };
            "#,
        )?;

        assert_eq!(res["coi"], true, "Main document must be crossOriginIsolated: {res}");
        assert_eq!(res["hasSab"], true, "SharedArrayBuffer must be exposed: {res}");
        assert_eq!(res["hasAtomics"], true, "Atomics must be exposed: {res}");
        assert_eq!(
            res["blankFrameCoi"], true,
            "Same-origin about:blank iframe must inherit crossOriginIsolated: {res}"
        );
        assert_eq!(
            res["wasmBufIsSab"], true,
            "Shared WebAssembly.Memory buffer must be SharedArrayBuffer: {res}"
        );
        assert_eq!(res["workerCoi"], true, "Worker must be crossOriginIsolated: {res}");
        assert_eq!(res["workerBefore"], 7, "Worker must observe main-thread Atomics write: {res}");
        assert_eq!(res["workerAfter"], 42, "Worker Atomics store mismatch: {res}");
        assert_eq!(
            res["mainReadAfter"], 42,
            "Main thread must observe worker Atomics store on SharedArrayBuffer: {res}"
        );
        Ok(())
    });

    // =========================================================================
    // 3. Vendored Stylo Fixes (color-scheme: normal, multi-anim unpause, cancel)
    // =========================================================================
    suite.run("stylo_color_scheme_normal_multi_animation_unpause_and_cancel_clear", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  :root {
    color-scheme: normal;
  }
  #sys-colors {
    color: CanvasText;
    background-color: Canvas;
  }
  @keyframes moveX {
    from { left: 0px; }
    to   { left: 100px; }
  }
  @keyframes fadeUp {
    from { opacity: 0.1; }
    to   { opacity: 1; }
  }
  #multi {
    position: absolute;
    left: 0px;
    opacity: 0.1;
    width: 40px;
    height: 40px;
    animation-name: moveX, fadeUp;
    animation-duration: 120ms, 120ms;
    animation-timing-function: linear, linear;
    animation-fill-mode: forwards, forwards;
    animation-play-state: paused, paused;
  }
  #multi.go {
    animation-play-state: running, running;
  }
  @keyframes flashOrange {
    from { background-color: rgb(255, 128, 0); }
    to   { background-color: rgb(255, 128, 0); }
  }
  #cancel-box {
    width: 50px;
    height: 50px;
    background-color: rgb(10, 20, 30);
    animation: flashOrange 10s linear infinite;
  }
  #cancel-box.stopped {
    animation: none;
  }
</style>
</head>
<body>
  <div id="sys-colors">Readable text</div>
  <div id="multi"></div>
  <div id="cancel-box"></div>
</body>
</html>"#;

        let view = harness.load_html(html)?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const sys = document.getElementById('sys-colors');
            const sysCs = getComputedStyle(sys);
            const canvasText = sysCs.color;
            const canvasBg = sysCs.backgroundColor;

            const multi = document.getElementById('multi');
            const cancelBox = document.getElementById('cancel-box');

            // Flush initial layout with both animations paused and cancel-box running orange.
            const pausedLeft = parseFloat(getComputedStyle(multi).left);
            const pausedOpacity = parseFloat(getComputedStyle(multi).opacity);
            const duringOrange = getComputedStyle(cancelBox).backgroundColor;

            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            multi.classList.add('go');
            cancelBox.classList.add('stopped');

            // Wait past the 120ms animation duration so both animations complete cleanly.
            await new Promise((r) => setTimeout(r, 320));
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

            return {
              canvasText,
              canvasBg,
              pausedLeft,
              pausedOpacity,
              afterLeft: parseFloat(getComputedStyle(multi).left),
              afterOpacity: parseFloat(getComputedStyle(multi).opacity),
              duringOrange,
              afterCancelBg: getComputedStyle(cancelBox).backgroundColor,
            };
            "#,
        )?;

        assert_eq!(
            res["canvasText"], "rgb(0, 0, 0)",
            "color-scheme: normal must resolve CanvasText to dark rgb(0, 0, 0), got {res}"
        );
        assert_eq!(
            res["canvasBg"], "rgb(255, 255, 255)",
            "color-scheme: normal must resolve Canvas to rgb(255, 255, 255), got {res}"
        );
        assert!(
            res["afterLeft"].as_f64().unwrap_or(0.0) > 80.0,
            "Multi-animation index 0 (`left`) must advance when unpaused, got {res}"
        );
        assert!(
            res["afterOpacity"].as_f64().unwrap_or(0.0) > 0.85,
            "Multi-animation index 1 (`opacity`) must advance when unpaused (Stylo replaced_index fix), got {res}"
        );
        assert_eq!(
            res["duringOrange"], "rgb(255, 128, 0)",
            "Running CSS animation should apply animated orange background, got {res}"
        );
        assert_eq!(
            res["afterCancelBg"], "rgb(10, 20, 30)",
            "Canceled CSS animation must clear stale animated background-color, got {res}"
        );
        Ok(())
    });

    // =========================================================================
    // 4. SVG APIs, GC-safe gradientTransform, descendant mutation, <use>, drawImage
    // =========================================================================
    suite.run("svg_create_transform_gradient_gc_stress_descendant_mutation_and_drawimage", || {
        let sprite_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 60 60">
  <g id="badge">
    <rect x="0" y="0" width="60" height="60" fill="#00cc44"/>
  </g>
</svg>"##;
        let _sprite_url = harness.server().register_route(
            "/v0114/sprite.svg",
            StatusCode::OK,
            "image/svg+xml",
            Vec::new(),
            sprite_svg.as_bytes().to_vec(),
        );

        let html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; background: #ffffff; }
  svg { display: block; }
</style>
</head>
<body>
  <svg id="anim-svg" width="240" height="80" viewBox="0 0 240 80">
    <defs>
      <linearGradient id="grad">
        <stop offset="0%" stop-color="#ff0000"/>
        <stop offset="100%" stop-color="#0000ff"/>
      </linearGradient>
    </defs>
    <g id="mover" transform="translate(10, 10)">
      <rect x="0" y="0" width="50" height="50" fill="#e61919"/>
    </g>
  </svg>
  <svg id="use-svg" width="80" height="80" viewBox="0 0 80 80">
    <use href="/v0114/sprite.svg#badge" x="10" y="10" width="60" height="60"/>
  </svg>
  <canvas id="out-canvas" width="64" height="64"></canvas>
</body>
</html>"##;

        let page_url = harness.server().register_html("/v0114/svg-page.html", html);
        let delegate = std::rc::Rc::new(astralis_web_tests::TestWebViewDelegate::new());
        let view = harness.load_url_with_options(
            WebViewOptions::new(page_url).delegate(delegate.clone()),
        )?;

        // 4A. createSVGTransform + gradientTransform.baseVal.initialize + GC stress loop.
        let api_res = harness.eval_async_json(
            &view,
            r#"
            const svg = document.getElementById('anim-svg');
            const grad = document.getElementById('grad');
            const t = svg.createSVGTransform();
            t.setTranslate(12, 34);
            grad.gradientTransform.baseVal.initialize(t);

            // GC-stress loop exercising `SVGTransformList::sync_anim_peer` cloning.
            const junk = [];
            for (let i = 0; i < 400; i++) {
              const ti = svg.createSVGTransform();
              ti.setRotate(i % 360, 0, 0);
              grad.gradientTransform.baseVal.initialize(ti);
              if ((i & 7) === 0) junk.push(new Array(256).fill(i));
            }
            const baseCount = grad.gradientTransform.baseVal.numberOfItems;
            const animCount = grad.gradientTransform.animVal.numberOfItems;

            // 4C. Draw external SVG <img> onto Canvas 2D and read back center pixel.
            const imgEl = new Image();
            await new Promise((resolve, reject) => {
              imgEl.onload = resolve;
              imgEl.onerror = () => reject(new Error('SVG img load failed'));
              imgEl.src = '/v0114/sprite.svg';
            });
            const canvas = document.getElementById('out-canvas');
            const ctx = canvas.getContext('2d');
            ctx.drawImage(imgEl, 0, 0, 64, 64);
            const px = Array.from(ctx.getImageData(32, 32, 1, 1).data);

            return { baseCount, animCount, drawImagePx: px };
            "#,
        )?;

        assert_eq!(api_res["baseCount"], 1, "gradientTransform.baseVal count mismatch: {api_res}");
        assert_eq!(api_res["animCount"], 1, "gradientTransform.animVal count mismatch: {api_res}");
        let px = api_res["drawImagePx"]
            .as_array()
            .ok_or_else(|| format!("missing drawImagePx: {api_res}"))?;
        let (r, g, b, a) = (
            px[0].as_u64().unwrap_or(0),
            px[1].as_u64().unwrap_or(0),
            px[2].as_u64().unwrap_or(0),
            px[3].as_u64().unwrap_or(0),
        );
        assert!(
            g > 150 && r < 60 && b < 110 && a > 240,
            "ctx.drawImage(svgImg) must paint green #00cc44 pixels, got rgba({r},{g},{b},{a})"
        );

        // 4B. Verify initial SVG rect at left (x=10..60) AND external <use> green badge (y=90..150).
        harness.wait_for_frame(&view, &delegate)?;
        let before_img = harness.take_screenshot(&view)?;
        let red_left_before = count_matching_pixels(&before_img, 12, 12, 58, 58, |[r, g, b, _]| {
            r > 180 && g < 70 && b < 70
        });
        let red_right_before =
            count_matching_pixels(&before_img, 132, 12, 178, 58, |[r, g, b, _]| {
                r > 180 && g < 70 && b < 70
            });
        let green_use_pixels =
            count_matching_pixels(&before_img, 12, 92, 68, 148, |[r, g, b, _]| {
                g > 150 && r < 60 && b < 110
            });
        assert!(
            red_left_before >= 1000 && red_right_before == 0,
            "Initial SVG rect should be on the left: left={red_left_before}, right={red_right_before}"
        );
        assert!(
            green_use_pixels >= 1000,
            "External <svg><use href='/v0114/sprite.svg#badge'> must paint green badge pixels, found {green_use_pixels}"
        );

        // Mutate SVG descendant `<g id="mover">` transform and verify pixels move to x=130..180.
        harness.eval_async_json(
            &view,
            r#"
            document.getElementById('mover').setAttribute('transform', 'translate(130, 10)');
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return true;
            "#,
        )?;
        harness.wait_for_frame(&view, &delegate)?;
        let after_img = harness.take_screenshot(&view)?;
        let red_left_after = count_matching_pixels(&after_img, 12, 12, 58, 58, |[r, g, b, _]| {
            r > 180 && g < 70 && b < 70
        });
        let red_right_after =
            count_matching_pixels(&after_img, 132, 12, 178, 58, |[r, g, b, _]| {
                r > 180 && g < 70 && b < 70
            });
        assert!(
            red_right_after >= 1000 && red_left_after == 0,
            "SVG descendant transform mutation must repaint pixels at new position: left={red_left_after}, right={red_right_after}"
        );
        Ok(())
    });

    // =========================================================================
    // 5. Canvas 2D Readback Cache & DynamicProperties Coherence
    // =========================================================================
    suite.run("canvas2d_clear_readback_cache_and_dynamic_properties_coherence", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; background: #ffffff; }
  #tile {
    position: absolute;
    left: 20px;
    top: 20px;
    width: 80px;
    height: 80px;
    transform: translate(0px, 0px);
    opacity: 1;
    background-color: rgb(220, 20, 20);
  }
</style>
</head>
<body>
  <div id="tile"></div>
  <canvas id="c" width="120" height="120" style="position:absolute; left:20px; top:140px;"></canvas>
</body>
</html>"#;

        let (view, delegate) = harness.load_html_with_delegate(html)?;

        // 5A. Verify Canvas 2D full-viewport clear + Script readback cache hit + invalidation.
        let canvas_res = harness.eval_json(
            &view,
            r#"
            const c = document.getElementById('c');
            const ctx = c.getContext('2d');

            // Fill red, then full-viewport overwrite with blue to verify clear fast-path.
            ctx.fillStyle = 'rgb(255, 0, 0)';
            ctx.fillRect(0, 0, 120, 120);
            ctx.fillStyle = 'rgb(0, 80, 240)';
            ctx.fillRect(0, 0, 120, 120);

            // Repeated getImageData hits the Script-side CachedFullImageData cache.
            const first = Array.from(ctx.getImageData(10, 10, 1, 1).data);
            const second = Array.from(ctx.getImageData(100, 100, 1, 1).data);

            // Mutate a sub-rect via fillRect and verify cache invalidation.
            ctx.fillStyle = 'rgb(0, 200, 40)';
            ctx.fillRect(50, 50, 20, 20);
            const mutated = Array.from(ctx.getImageData(60, 60, 1, 1).data);
            const untouched = Array.from(ctx.getImageData(10, 10, 1, 1).data);

            return { first, second, mutated, untouched };
            "#,
        )?;
        assert_eq!(canvas_res["first"], serde_json::json!([0, 80, 240, 255]));
        assert_eq!(canvas_res["second"], serde_json::json!([0, 80, 240, 255]));
        assert_eq!(canvas_res["mutated"], serde_json::json!([0, 200, 40, 255]));
        assert_eq!(canvas_res["untouched"], serde_json::json!([0, 80, 240, 255]));

        // 5B. Paint initial frame, then mutate transform + backgroundColor + opacity via DynamicProperties.
        harness.wait_for_frame(&view, &delegate)?;
        let before_img = harness.take_screenshot(&view)?;
        let before_red = count_matching_pixels(&before_img, 25, 25, 95, 95, |[r, g, b, _]| {
            r > 180 && g < 60 && b < 60
        });
        assert!(before_red >= 2000, "Initial tile must paint red at x=20..100, got {before_red}");

        let rect_res = harness.eval_async_json(
            &view,
            r#"
            const tile = document.getElementById('tile');
            tile.style.transform = 'translate(140px, 0px)';
            tile.style.backgroundColor = 'rgb(0, 128, 255)';
            tile.style.opacity = '0.9';
            const rect = tile.getBoundingClientRect();
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
            "#,
        )?;
        assert!(
            (rect_res["left"].as_f64().unwrap_or(0.0) - 160.0).abs() < 1.0,
            "getBoundingClientRect().left must reflect translated DynamicProperties position (160), got {rect_res}"
        );

        harness.wait_for_frame(&view, &delegate)?;
        let after_img = harness.take_screenshot(&view)?;
        let old_pos_non_white =
            count_matching_pixels(&after_img, 25, 25, 95, 95, |[r, g, b, _]| {
                r < 240 || g < 240 || b < 240
            });
        let new_pos_blue = count_matching_pixels(&after_img, 165, 25, 235, 95, |[r, g, b, _]| {
            b > 200 && r < 60 && g > 100
        });
        assert_eq!(
            old_pos_non_white, 0,
            "Old tile location must clear to white after DynamicProperties transform update, found {old_pos_non_white}"
        );
        assert!(
            new_pos_blue >= 2000,
            "Translated tile must paint new DynamicProperties blue color at x=160..240, found {new_pos_blue}"
        );
        Ok(())
    });

    suite.finish();
}
