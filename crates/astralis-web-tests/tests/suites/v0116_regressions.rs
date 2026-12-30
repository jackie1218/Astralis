//! Headless Servo Integration & Regression Test Suite for Astralis v0.1.16 Fixes.
//!
//! Covers all 4 v0.1.16 MotionMark 1.3.2 rendering & performance regression fixes end-to-end:
//! 1. **Paths collinear reversing Béziers & `[a, b, a, b]` inflection `NaN` protection**:
//!    - Verifies collinear reversing cubic (`p0 == p3`), collinear reversing quadratic excursion,
//!      and MotionMark `stroke #6498`-style multi-segment `[a, b, a, b]` stationary-inflection
//!      cubics render completely under both CPU (`VelloCPUDrawTarget`) and GPU
//!      (`ASTRALIS_FORCE_GPU_CANVAS2D=1`).
//! 2. **Canvas Arcs load / unload / reload cycle with zero ghost pixels**:
//!    - Verifies `SimpleCanvasStage(CanvasArc)` stroked arcs and pie wedges unload cleanly from
//!      `C=60 -> C=3 -> C=0 -> C=40 -> C=0` with exact `0` residual pixels whenever unloaded.
//! 3. **Images multi-canvas position & visibility coherence**:
//!    - Verifies 40 positioned `50×50` `translateZ(0)` `<canvas>` tiles using `putImageData`,
//!      `drawImage`, `style.left`/`style.top`, and `display: none`/`block` stay 100% coherent
//!      with zero stale upper-band ghost tiles or old colors after visibility/position updates.
//! 4. **Suits fast inline SVG dynamic animation, `resvg` fallback parity, & HiDPI (`dpr = 2.0`)**:
//!    - Verifies inline `<svg>` with `objectBoundingBox` `<clipPath>` + rotated `<linearGradient>`
//!      clipped `<rect>`s and `<path>`s animates `transform`, `gradientTransform`, and `stop-color`
//!      cleanly at both `dpr = 1.0` and `dpr = 2.0`, and verifies `stroke`/`<text>` ineligible SVGs
//!      still fall back cleanly to `resvg`.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, WebViewOptions};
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
    let mut suite = SpecSuiteRunner::new("v0116_regressions");

    // =========================================================================
    // 1. Paths Collinear Reversing Béziers & Stationary-Inflection NaN Fix
    // =========================================================================
    suite.run("paths_collinear_reversing_and_nan_inflection_complete", || {
        let html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; background: #f0f0f0; overflow: hidden; }
  canvas { display: block; }
</style>
</head>
<body>
  <canvas id="stage" width="600" height="400"></canvas>
</body>
</html>"##;

        let (view, delegate) = harness.load_html_with_delegate(html)?;
        harness.wait_for_frame(&view, &delegate)?;

        let readback = harness.eval_async_json(
            &view,
            r##"
            const c = document.getElementById('stage');
            const ctx = c.getContext('2d');
            ctx.clearRect(0, 0, 600, 400);
            ctx.lineJoin = 'bevel';
            ctx.lineCap = 'butt';

            // 1A. Reversing collinear cubic (`p0 == p3`): excursion reaches x ≈ 342.3.
            ctx.strokeStyle = '#101010';
            ctx.lineWidth = 14;
            ctx.beginPath();
            ctx.moveTo(400, 120);
            ctx.bezierCurveTo(300, 120, 350, 120, 400, 120);
            ctx.stroke();

            // 1B. Reversing collinear quadratic: excursion reaches x = 337.5 (past p2 = 360).
            ctx.strokeStyle = '#0050e0';
            ctx.lineWidth = 14;
            ctx.beginPath();
            ctx.moveTo(400, 200);
            ctx.quadraticCurveTo(300, 200, 360, 200);
            ctx.stroke();

            // 1C. Multi-segment path starting with symmetric collinear cubic `p = [a, b, a, b]`.
            ctx.strokeStyle = '#e01040';
            ctx.lineWidth = 10;
            ctx.beginPath();
            ctx.moveTo(120, 280);
            ctx.bezierCurveTo(60, 280, 120, 280, 60, 280);
            ctx.lineTo(60, 340);
            ctx.lineTo(200, 340);
            ctx.stroke();

            // 1D. Exact MotionMark `stroke #6498` floating-point grid `[a, b, a, b]` double-root
            //     cubic (triggers positive-discriminant near-duplicate roots in kurbo::do_linear)
            //     followed by trailing segments.
            ctx.strokeStyle = '#e01040';
            ctx.lineWidth = 10;
            ctx.beginPath();
            ctx.moveTo(83.33333333333333, 70.7317073170732);
            ctx.bezierCurveTo(
                38.888888888888886, 70.7317073170732,
                83.33333333333333, 70.7317073170732,
                38.888888888888886, 70.7317073170732
            );
            ctx.lineTo(180, 70.7317073170732);
            ctx.lineTo(180, 120);
            ctx.stroke();

            const revCubicPx = Array.from(ctx.getImageData(365, 120, 1, 1).data);
            const revQuadPx = Array.from(ctx.getImageData(346, 200, 1, 1).data);
            const inflectTailPx = Array.from(ctx.getImageData(180, 100, 1, 1).data);
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return { revCubicPx, revQuadPx, inflectTailPx };
            "##,
        )?;

        let px = |key: &str| -> [u64; 4] {
            let a = readback[key].as_array().expect("pixel array");
            [
                a[0].as_u64().unwrap_or(0),
                a[1].as_u64().unwrap_or(0),
                a[2].as_u64().unwrap_or(0),
                a[3].as_u64().unwrap_or(0),
            ]
        };
        let rc = px("revCubicPx");
        assert!(
            rc[0] < 40 && rc[1] < 40 && rc[2] < 40 && rc[3] > 240,
            "getImageData reversing cubic p0==p3 at (365,120) must be opaque black, got {rc:?}"
        );
        let rq = px("revQuadPx");
        assert!(
            rq[2] > 180 && rq[0] < 40 && rq[3] > 240,
            "getImageData reversing quad excursion at (346,200) must be opaque blue, got {rq:?}"
        );
        let it = px("inflectTailPx");
        assert!(
            it[0] > 180 && it[1] < 50 && it[3] > 240,
            "getImageData [a,b,a,b] trailing segment at (180,100) must be opaque red, got {it:?}"
        );

        let shot = harness.take_screenshot(&view)?;
        let dark_cubic = count_matching_pixels(
            &shot,
            345,
            115,
            395,
            125,
            |[r, g, b, _]| r < 50 && g < 50 && b < 50,
        );
        assert!(
            dark_cubic >= 300,
            "Reversing collinear cubic p0==p3 must render dark ink in x=345..395, got {dark_cubic} px"
        );

        let blue_quad = count_matching_pixels(
            &shot,
            338,
            195,
            356,
            205,
            |[r, _, b, _]| b > 170 && r < 50,
        );
        assert!(
            blue_quad >= 120,
            "Reversing collinear quadratic must not truncate at x=360; got {blue_quad} blue px in x=338..356"
        );

        let is_red = |[r, g, b, _]: [u8; 4]| r > 180 && g < 60 && b < 100;
        let red_cubic = count_matching_pixels(&shot, 70, 276, 110, 284, is_red);
        let red_vert = count_matching_pixels(&shot, 56, 295, 64, 335, is_red);
        let red_horiz = count_matching_pixels(&shot, 80, 336, 190, 344, is_red);
        let red_fp_cubic = count_matching_pixels(&shot, 45, 66, 78, 75, is_red);
        let red_fp_tail = count_matching_pixels(&shot, 176, 85, 184, 115, is_red);
        assert!(
            red_cubic >= 200 && red_vert >= 200 && red_horiz >= 500,
            "Multi-segment [a,b,a,b] path must render all segments (cubic={red_cubic}, vert={red_vert}, horiz={red_horiz})"
        );
        assert!(
            red_fp_cubic >= 150 && red_fp_tail >= 150,
            "Float-grid stroke #6498 [a,b,a,b] multi-segment path must not be wiped by NaN (cubic={red_fp_cubic}, tail={red_fp_tail})"
        );
        Ok(())
    });

    // =========================================================================
    // 2. Canvas Arcs Load -> Unload -> Reload -> Unload Zero Ghosts
    // =========================================================================
    suite.run("canvas_arcs_unload_reload_zero_ghosts", || {
        let html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; background: #f0f0f0; overflow: hidden; }
  canvas { display: block; }
</style>
</head>
<body>
  <canvas id="stage" width="600" height="400"></canvas>
  <script>
    window.__renderArcs = function(count) {
      const c = document.getElementById('stage');
      const ctx = c.getContext('2d');
      ctx.clearRect(0, 0, 600, 400);
      const colors = ['#101010', '#e01040', '#10c030', '#e05010', '#606060'];
      for (let i = 0; i < count; i++) {
        const cx = 60 + ((i * 79) % 480);
        const cy = 60 + ((i * 53) % 280);
        const r = 24 + (i % 6) * 9;
        const start = (i * 0.43) % (Math.PI * 2);
        const end = start + 1.0 + (i % 4) * 0.9;
        const ccw = (i % 2) === 1;
        const color = colors[i % colors.length];
        if (i % 4 === 0) {
          ctx.fillStyle = color;
          ctx.beginPath();
          ctx.lineTo(cx, cy);
          ctx.arc(cx, cy, r, start, end, ccw);
          ctx.lineTo(cx, cy);
          ctx.fill();
        } else {
          ctx.strokeStyle = color;
          ctx.lineWidth = 4 + (i % 5) * 4;
          ctx.lineCap = 'butt';
          ctx.beginPath();
          ctx.arc(cx, cy, r, start, end, ccw);
          ctx.stroke();
        }
      }
      return count;
    };
  </script>
</body>
</html>"##;

        let (view, delegate) = harness.load_html_with_delegate(html)?;
        harness.wait_for_frame(&view, &delegate)?;

        let count_ink = |img: &RgbaImage| -> usize {
            count_matching_pixels(img, 0, 0, 600, 400, |[r, g, b, _]| {
                r.abs_diff(240) > 15 || g.abs_diff(240) > 15 || b.abs_diff(240) > 15
            })
        };
        let render_step = |count: usize| -> Result<usize, String> {
            harness.eval_async_json(
                &view,
                &format!(
                    "window.__renderArcs({count}); \
                     await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))); \
                     return {count};"
                ),
            )?;
            let shot = harness.take_screenshot(&view)?;
            Ok(count_ink(&shot))
        };

        let ink_60 = render_step(60)?;
        assert!(
            ink_60 > 5_000,
            "Canvas Arcs C=60 must paint substantial ink, got {ink_60} px"
        );

        let ink_3 = render_step(3)?;
        assert!(
            ink_3 > 0 && ink_3 < ink_60 / 3,
            "Canvas Arcs unload C=60 ({ink_60}) -> C=3 ({ink_3}) must sharply reduce ink"
        );

        let ink_0a = render_step(0)?;
        assert_eq!(
            ink_0a, 0,
            "Canvas Arcs unload to C=0 must leave exact 0 ghost ink pixels, found {ink_0a}"
        );

        let ink_40 = render_step(40)?;
        assert!(
            ink_40 > 3_000,
            "Canvas Arcs reload to C=40 must restore ink, got {ink_40} px"
        );

        let ink_0b = render_step(0)?;
        assert_eq!(
            ink_0b, 0,
            "Canvas Arcs second unload to C=0 must leave exact 0 ghost ink pixels, found {ink_0b}"
        );
        Ok(())
    });

    // =========================================================================
    // 3. Images Multi-Canvas Position & Visibility Coherence
    // =========================================================================
    suite.run("images_multi_canvas_position_and_visibility_coherence", || {
        let html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body {
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    background: #f0f0f0;
    overflow: hidden;
  }
  #stage {
    position: relative;
    width: 750px;
    height: 450px;
  }
  .tile {
    position: absolute;
    transform: translateZ(0);
    display: block;
  }
</style>
</head>
<body>
  <div id="stage"></div>
</body>
</html>"##;

        let (view, delegate) = harness.load_html_with_delegate(html)?;
        harness.wait_for_frame(&view, &delegate)?;

        // Phase 1: Create 40 positioned 50x50 `translateZ(0)` canvases (20 crimson in upper band,
        // 20 green in middle band), using both `putImageData` and `drawImage`.
        harness.eval_async_json(
            &view,
            r##"
            const stage = document.getElementById('stage');
            const makeSprite = (color) => {
                const s = document.createElement('canvas');
                s.width = 50;
                s.height = 50;
                const sctx = s.getContext('2d');
                sctx.fillStyle = color;
                sctx.fillRect(0, 0, 50, 50);
                return s;
            };
            window.__sprites = {
                red: makeSprite('#e01040'),
                green: makeSprite('#10c030'),
                blue: makeSprite('#1050e0'),
            };
            window.__tiles = [];
            for (let i = 0; i < 40; i++) {
                const el = document.createElement('canvas');
                el.className = 'tile';
                el.width = 50;
                el.height = 50;
                const col = i % 10;
                const row = Math.floor(i / 10);
                el.style.left = (20 + col * 68) + 'px';
                el.style.top = (row < 2 ? 20 + row * 60 : 210 + (row - 2) * 60) + 'px';
                stage.appendChild(el);
                const ctx = el.getContext('2d');
                if (i < 20) {
                    const img = ctx.createImageData(50, 50);
                    for (let p = 0; p < img.data.length; p += 4) {
                        img.data[p] = 224;
                        img.data[p + 1] = 16;
                        img.data[p + 2] = 64;
                        img.data[p + 3] = 255;
                    }
                    ctx.putImageData(img, 0, 0);
                } else {
                    ctx.drawImage(window.__sprites.green, 0, 0, 50, 50);
                }
                window.__tiles.push({ el, ctx });
            }
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return window.__tiles.length;
            "##,
        )?;

        let shot1 = harness.take_screenshot(&view)?;
        let upper_red_before = count_matching_pixels(
            &shot1,
            0,
            10,
            740,
            145,
            |[r, g, b, _]| r > 180 && g < 60 && b < 100,
        );
        assert!(
            upper_red_before >= 25_000,
            "Initial upper band must paint crimson 50x50 tiles, got {upper_red_before} px"
        );

        // Phase 2: Step 6 consecutive rAF mutations mixing `putImageData`, `drawImage`,
        // `style.left`/`style.top`, and `display: none`/`block`, ending with the top 20 tiles
        // hidden and the remaining 20 tiles relocated to y=240..360 painted fresh royal blue.
        harness.eval_async_json(
            &view,
            r##"
            const tiles = window.__tiles;
            const sprites = window.__sprites;
            for (let step = 0; step < 6; step++) {
                await new Promise((r) => requestAnimationFrame(r));
                for (let i = 0; i < 40; i++) {
                    const { el, ctx } = tiles[i];
                    if (step < 5) {
                        // Oscillate visibility, position, and pixel contents across intermediate frames.
                        const hide = (i + step) % 3 === 0;
                        el.style.display = hide ? 'none' : 'block';
                        if (!hide) {
                            const data = ctx.getImageData(0, 0, 50, 50);
                            for (let p = 3; p < data.data.length; p += 4) {
                                data.data[p] = Math.max(128, data.data[p] - 10);
                            }
                            ctx.putImageData(data, 0, 0);
                            if ((i + step) % 2 === 0) {
                                ctx.clearRect(0, 0, 50, 50);
                                ctx.drawImage(step % 2 === 0 ? sprites.red : sprites.green, 0, 0, 50, 50);
                            }
                            el.style.left = (20 + ((i + step) % 10) * 68) + 'px';
                        }
                    } else {
                        // Final settled state: hide top 20, move bottom 20 into lower band painted blue.
                        if (i < 20) {
                            el.style.display = 'none';
                        } else {
                            el.style.display = 'block';
                            const idx = i - 20;
                            const col = idx % 10;
                            const row = Math.floor(idx / 10);
                            el.style.left = (20 + col * 68) + 'px';
                            el.style.top = (240 + row * 65) + 'px';
                            ctx.clearRect(0, 0, 50, 50);
                            if (idx % 2 === 0) {
                                ctx.drawImage(sprites.blue, 0, 0, 50, 50);
                            } else {
                                const img = ctx.createImageData(50, 50);
                                for (let p = 0; p < img.data.length; p += 4) {
                                    img.data[p] = 16;
                                    img.data[p + 1] = 80;
                                    img.data[p + 2] = 224;
                                    img.data[p + 3] = 255;
                                }
                                ctx.putImageData(img, 0, 0);
                            }
                        }
                    }
                }
            }
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return true;
            "##,
        )?;

        let shot2 = harness.take_screenshot(&view)?;
        let upper_stale = count_matching_pixels(&shot2, 0, 0, 750, 190, |[r, g, b, _]| {
            r.abs_diff(240) > 15 || g.abs_diff(240) > 15 || b.abs_diff(240) > 15
        });
        assert_eq!(
            upper_stale, 0,
            "Upper band must have 0 stale pixels after hiding top 20 tiles, found {upper_stale}"
        );

        let lower_blue = count_matching_pixels(
            &shot2,
            0,
            230,
            750,
            400,
            |[r, _, b, _]| b > 170 && r < 60,
        );
        let lower_stale_red_or_green = count_matching_pixels(
            &shot2,
            0,
            230,
            750,
            400,
            |[r, g, b, _]| (r > 160 && b < 80) || (g > 150 && b < 80),
        );
        assert!(
            lower_blue >= 25_000,
            "Lower band must render relocated royal-blue 50x50 tiles, got {lower_blue} px"
        );
        assert_eq!(
            lower_stale_red_or_green, 0,
            "Lower band must have 0 stale red/green pixels from prior frames, found {lower_stale_red_or_green}"
        );
        Ok(())
    });

    // =========================================================================
    // 4. Suits Fast Inline SVG Dynamic Animation, resvg Fallback, & HiDPI 2x
    // =========================================================================
    suite.run("suits_fast_svg_dynamic_animation_and_resvg_parity", || {
        let suits_html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; width: 100%; height: 100%; background: #f0f0f0; overflow: hidden; }
  #stage { position: absolute; left: 0; top: 0; display: block; }
</style>
</head>
<body>
  <svg id="stage" width="600" height="400" xmlns="http://www.w3.org/2000/svg">
    <defs id="shapes">
      <clipPath id="shape-0" clipPathUnits="objectBoundingBox">
        <path d="M 0.5 0.05 L 0.95 0.5 L 0.5 0.95 L 0.05 0.5 Z"/>
      </clipPath>
      <clipPath id="shape-1" clipPathUnits="objectBoundingBox">
        <path d="M 0.5 0.9 C 0.15 0.65 0.05 0.45 0.05 0.3 C 0.05 0.12 0.2 0.05 0.35 0.05 C 0.44 0.05 0.48 0.12 0.5 0.2 C 0.52 0.12 0.56 0.05 0.65 0.05 C 0.8 0.05 0.95 0.12 0.95 0.3 C 0.95 0.45 0.85 0.65 0.5 0.9 Z"/>
      </clipPath>
      <clipPath id="shape-2" clipPathUnits="objectBoundingBox">
        <path d="M 0.5 0.05 C 0.72 0.05 0.9 0.25 0.9 0.5 C 0.9 0.75 0.72 0.95 0.5 0.95 C 0.28 0.95 0.1 0.75 0.1 0.5 C 0.1 0.25 0.28 0.05 0.5 0.05 Z"/>
      </clipPath>
      <clipPath id="shape-3" clipPathUnits="objectBoundingBox">
        <path d="M 0.1 0.1 L 0.9 0.1 L 0.9 0.9 L 0.1 0.9 Z"/>
      </clipPath>
    </defs>
    <defs id="gradients"></defs>
  </svg>
</body>
</html>"##;

        // 4A. DPR = 1.0: 10 clipped <rect>s + 10 <path>s with 20 rotated <linearGradient>s,
        //     animating transform + gradientTransform + stop-color across multiple frames.
        {
            let (view, delegate) = harness.load_html_with_delegate(suits_html)?;
            harness.wait_for_frame(&view, &delegate)?;

            harness.eval_async_json(
                &view,
                r##"
                const svgNS = 'http://www.w3.org/2000/svg';
                const stage = document.getElementById('stage');
                const grads = document.getElementById('gradients');
                window.__items = [];
                window.__grads = [];
                const suitPathD = 'M 25 2 L 48 25 L 25 48 L 2 25 Z';

                for (let i = 0; i < 20; i++) {
                    const lg = document.createElementNS(svgNS, 'linearGradient');
                    lg.id = 'grad-' + i;
                    lg.setAttribute('gradientTransform', 'rotate(' + ((i * 19) % 360) + ' 0.5 0.5)');
                    const s0 = document.createElementNS(svgNS, 'stop');
                    s0.setAttribute('offset', '0%');
                    s0.setAttribute('stop-color', '#e01040');
                    const s1 = document.createElementNS(svgNS, 'stop');
                    s1.setAttribute('offset', '100%');
                    s1.setAttribute('stop-color', '#e06010');
                    lg.appendChild(s0);
                    lg.appendChild(s1);
                    grads.appendChild(lg);
                    window.__grads.push({ lg, s0, s1 });

                    const col = i % 10;
                    const row = Math.floor(i / 10);
                    const tx = 20 + col * 56;
                    const ty = 25 + row * 70;
                    let el;
                    if (i < 10) {
                        el = document.createElementNS(svgNS, 'rect');
                        el.setAttribute('x', '0');
                        el.setAttribute('y', '0');
                        el.setAttribute('width', '50');
                        el.setAttribute('height', '50');
                        el.setAttribute('clip-path', 'url(#shape-' + (i % 4) + ')');
                    } else {
                        el = document.createElementNS(svgNS, 'path');
                        el.setAttribute('d', suitPathD);
                    }
                    el.setAttribute('fill', 'url(#grad-' + i + ')');
                    el.setAttribute('transform', 'translate(' + tx + ', ' + ty + ')');
                    stage.appendChild(el);
                    window.__items.push(el);
                }

                await new Promise((r) =>
                    requestAnimationFrame(() =>
                        requestAnimationFrame(() =>
                            requestAnimationFrame(() => setTimeout(() => requestAnimationFrame(r), 80))
                        )
                    )
                );
                return window.__items.length;
                "##,
            )?;

            let img1 = harness.take_screenshot(&view)?;
            let top_warm = count_matching_pixels(
                &img1,
                0,
                15,
                600,
                190,
                |[r, _, b, _]| r > 160 && b < 100,
            );
            let bottom_before = count_matching_pixels(
                &img1,
                0,
                220,
                600,
                395,
                |[r, g, b, _]| r.abs_diff(240) > 15 || g.abs_diff(240) > 15 || b.abs_diff(240) > 15,
            );
            assert!(
                top_warm >= 5_000,
                "Suits SVG initial top half must render warm clipped rects & paths, got {top_warm} px"
            );
            assert_eq!(
                bottom_before, 0,
                "Suits SVG bottom half must be empty before animation, got {bottom_before} px"
            );

            // Animate across 3 frames: relocate all 20 items to bottom half, rotate gradients,
            // and mutate stop-color to blue/cyan.
            harness.eval_async_json(
                &view,
                r##"
                for (let f = 1; f <= 3; f++) {
                    await new Promise((r) => requestAnimationFrame(r));
                    for (let i = 0; i < 20; i++) {
                        const col = i % 10;
                        const row = Math.floor(i / 10);
                        const tx = 20 + col * 56;
                        const ty = (f < 3 ? 120 + f * 40 : 240) + row * 70;
                        window.__items[i].setAttribute('transform', 'translate(' + tx + ', ' + ty + ')');
                        window.__grads[i].lg.setAttribute(
                            'gradientTransform',
                            'rotate(' + (((i * 23) + f * 45) % 360) + ' 0.5 0.5)'
                        );
                        if (f === 3) {
                            window.__grads[i].s0.setAttribute('stop-color', '#1050e0');
                            window.__grads[i].s1.setAttribute('stop-color', '#10b0e0');
                        }
                    }
                }
                await new Promise((r) =>
                    requestAnimationFrame(() =>
                        requestAnimationFrame(() =>
                            requestAnimationFrame(() => setTimeout(() => requestAnimationFrame(r), 80))
                        )
                    )
                );
                return true;
                "##,
            )?;

            let img2 = harness.take_screenshot(&view)?;
            let top_after = count_matching_pixels(
                &img2,
                0,
                15,
                600,
                200,
                |[r, g, b, _]| r.abs_diff(240) > 15 || g.abs_diff(240) > 15 || b.abs_diff(240) > 15,
            );
            let bottom_left_blue = count_matching_pixels(
                &img2,
                10,
                230,
                295,
                390,
                |[r, _, b, _]| b > 160 && r < 90,
            );
            let bottom_right_blue = count_matching_pixels(
                &img2,
                300,
                230,
                590,
                390,
                |[r, _, b, _]| b > 160 && r < 90,
            );
            assert_eq!(
                top_after, 0,
                "Animated Suits SVG must leave 0 ghost pixels in old top region, found {top_after}"
            );
            assert!(
                bottom_left_blue >= 2_500 && bottom_right_blue >= 2_500,
                "Animated Suits SVG must render full-stage blue/cyan particles across left ({bottom_left_blue}) & right ({bottom_right_blue}) quadrants"
            );
        }

        // 4B. Eligibility fallback to `resvg` (`stroke` + `<text>`): first WebView already dropped.
        {
            let fallback_html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; background: #f0f0f0; overflow: hidden; }
  svg { display: block; }
</style>
</head>
<body>
  <svg id="fallback" width="400" height="200" xmlns="http://www.w3.org/2000/svg">
    <rect x="20" y="20" width="360" height="160" fill="none" stroke="#10c030" stroke-width="14"/>
    <circle cx="200" cy="100" r="45" fill="none" stroke="#e01040" stroke-width="12" stroke-dasharray="20 8"/>
    <text x="140" y="115" font-family="sans-serif" font-size="42" font-weight="bold" fill="#e01040">SVG</text>
  </svg>
</body>
</html>"##;
            let (fb_view, fb_delegate) = harness.load_html_with_delegate(fallback_html)?;
            harness.wait_for_frame(&fb_view, &fb_delegate)?;

            let fb_img = harness.take_screenshot(&fb_view)?;
            let green_stroke = count_matching_pixels(
                &fb_img,
                10,
                10,
                390,
                190,
                |[r, g, b, _]| g > 150 && r < 70 && b < 90,
            );
            let red_fallback = count_matching_pixels(
                &fb_img,
                100,
                40,
                300,
                165,
                |[r, g, b, _]| r > 170 && g < 70 && b < 100,
            );
            assert!(
                green_stroke >= 3_000,
                "Ineligible stroked SVG must fall back to resvg and render green stroke border, got {green_stroke} px"
            );
            assert!(
                red_fallback >= 1_500,
                "Ineligible stroke-dasharray + <text> SVG must fall back to resvg and render red geometry, got {red_fallback} px"
            );
        }

        // 4C. HiDPI (`dpr = 2.0`, 800x600 physical = 400x300 CSS): previous WebViews dropped.
        {
            let hi_html = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; width: 100%; height: 100%; background: #f0f0f0; overflow: hidden; }
  #stage { position: absolute; left: 0; top: 0; display: block; }
</style>
</head>
<body>
  <svg id="stage" width="400" height="300" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <clipPath id="hi-diamond" clipPathUnits="objectBoundingBox">
        <path d="M 0.5 0.05 L 0.95 0.5 L 0.5 0.95 L 0.05 0.5 Z"/>
      </clipPath>
    </defs>
    <defs id="hi-grads"></defs>
  </svg>
</body>
</html>"##;
            let url_hi = harness.server().register_inline_html(hi_html);
            let (hi_view, hi_delegate) =
                harness.open_webview(WebViewOptions::new(url_hi).hidpi_scale_factor(2.0))?;
            harness.wait_for_frame(&hi_view, &hi_delegate)?;

            let dpr_res = harness.eval_async_json(
                &hi_view,
                r##"
                const svgNS = 'http://www.w3.org/2000/svg';
                const stage = document.getElementById('stage');
                const grads = document.getElementById('hi-grads');
                const items = [];
                const stops = [];
                for (let i = 0; i < 20; i++) {
                    const lg = document.createElementNS(svgNS, 'linearGradient');
                    lg.id = 'hg-' + i;
                    lg.setAttribute('gradientTransform', 'rotate(' + ((i * 25) % 360) + ' 0.5 0.5)');
                    const s0 = document.createElementNS(svgNS, 'stop');
                    s0.setAttribute('offset', '0%');
                    s0.setAttribute('stop-color', '#e01040');
                    const s1 = document.createElementNS(svgNS, 'stop');
                    s1.setAttribute('offset', '100%');
                    s1.setAttribute('stop-color', '#e06010');
                    lg.appendChild(s0);
                    lg.appendChild(s1);
                    grads.appendChild(lg);
                    stops.push([s0, s1]);

                    const el = i < 10
                        ? document.createElementNS(svgNS, 'rect')
                        : document.createElementNS(svgNS, 'path');
                    if (i < 10) {
                        el.setAttribute('x', '0');
                        el.setAttribute('y', '0');
                        el.setAttribute('width', '40');
                        el.setAttribute('height', '40');
                        el.setAttribute('clip-path', 'url(#hi-diamond)');
                    } else {
                        el.setAttribute('d', 'M 20 2 L 38 20 L 20 38 L 2 20 Z');
                    }
                    el.setAttribute('fill', 'url(#hg-' + i + ')');
                    el.setAttribute('transform', 'translate(20, 20)');
                    stage.appendChild(el);
                    items.push(el);
                }

                await new Promise((r) => requestAnimationFrame(r));
                // Animate all 20 particles into bottom-right CSS quadrant (x=210..340, y=160..240)
                // -> physical pixels (420..760, 320..560) at DPR=2.0, with green gradient stops.
                for (let i = 0; i < 20; i++) {
                    const col = i % 5;
                    const row = Math.floor(i / 5);
                    items[i].setAttribute(
                        'transform',
                        'translate(' + (210 + col * 32) + ', ' + (160 + row * 24) + ')'
                    );
                    stops[i][0].setAttribute('stop-color', '#10c030');
                    stops[i][1].setAttribute('stop-color', '#20e060');
                }
                await new Promise((r) =>
                    requestAnimationFrame(() =>
                        requestAnimationFrame(() =>
                            requestAnimationFrame(() => setTimeout(() => requestAnimationFrame(r), 80))
                        )
                    )
                );
                return { dpr: window.devicePixelRatio };
                "##,
            )?;
            assert!(
                (dpr_res["dpr"].as_f64().unwrap_or(0.0) - 2.0).abs() < 0.01,
                "Expected devicePixelRatio=2.0, got {dpr_res}"
            );

            let hi_img = harness.take_screenshot(&hi_view)?;
            let hi_green = count_matching_pixels(
                &hi_img,
                410,
                310,
                770,
                570,
                |[r, g, b, _]| g > 150 && r < 90 && b < 130,
            );
            assert!(
                hi_green >= 8_000,
                "HiDPI DPR=2.0 Suits SVG must paint crisp green particles in physical (410..770, 310..570), got {hi_green} px"
            );
        }

        Ok(())
    });

    suite.finish();
}
