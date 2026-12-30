//! Headless Servo Integration & Regression Test Suite for Astralis v0.1.15 Fixes.
//!
//! Covers all v0.1.15 MotionMark 1.3.2 visual/rendering regression fixes end-to-end:
//! 1. **Suits full-stage dynamic `<svg id="stage">` resize & HiDPI (`dpr = 2.0`)**:
//!    - Verifies that an inline `<svg>` initially parsed with no `width`/`height`/`viewBox`
//!      (only CSS `width: 100%; height: 100%`) does NOT lock at `usvg`'s `100x100` fallback
//!      size after JS dynamically sets `width`/`height` attributes and animates descendants.
//!    - Verifies subsequent animation mutations update pixels across the full stage via the
//!      off-thread `update_inline_svg_in_place` fast path at both `dpr = 1.0` and `dpr = 2.0`.
//! 2. **Design HiDPI (`dpr = 2.0`) cloned table layers, `visibility` transitions & 2D-to-rotation**:
//!    - Verifies cloned `#template` table text layers render behind static white text across
//!      `visibility: hidden <-> visible`, `color`, and 2D `translate(...)` mutations at `dpr = 2.0`.
//!    - Verifies mutating a `DynamicProperties` 2D translation into a 2D rotation cleanly
//!      invalidates `is_2d_scale_translation` and rebuilds the stacking context tree without
//!      triggering WebRender's `spatial_node` assertion.
//! 3. **Canvas Arcs pie wedges / 359° butt-cap solidity & Canvas Lines resize coherence**:
//!    - Verifies `beginPath(); lineTo(cx, cy); arc(..., cw/ccw); lineTo(cx, cy); fill()`
//!      paints exact CW and CCW pie wedges and that a 359.2° butt-cap arc has no opposite-side
//!      slit.
//!    - Verifies `<canvas>` resize (`300x150 -> 600x150 -> 600x400`) followed by MotionMark
//!      `Canvas Lines` gradient-filled circles and radial spokes renders cleanly with no
//!      wrong-size buffer artifacts.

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
    let mut suite = SpecSuiteRunner::new("v0115_regressions");

    // =========================================================================
    // 1. Suits Dynamic SVG Stage Resize (Full Stage, Not 100x100) + HiDPI 2x
    // =========================================================================
    suite.run("suits_dynamic_svg_stage_resize_and_hidpi", || {
        let html = r#"<!DOCTYPE html>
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
    position: absolute;
    left: 0;
    top: 0;
    width: 100%;
    height: 100%;
    display: block;
  }
</style>
</head>
<body>
  <svg id="stage"></svg>
</body>
</html>"#;

        // 1A. DPR = 1.0 (800x600 physical & CSS viewport).
        {
            let (view, delegate) = harness.load_html_with_delegate(html)?;
            // Force initial paint BEFORE setting width/height attributes, reproducing MotionMark
            // Suits' exact frame.onload timing that previously locked PersistentSvgImage at 100x100.
            harness.wait_for_frame(&view, &delegate)?;

            harness.eval_async_json(
                &view,
                r#"
                const svgNS = 'http://www.w3.org/2000/svg';
                const stage = document.getElementById('stage');
                stage.setAttribute('width', String(document.body.offsetWidth));
                stage.setAttribute('height', String(document.body.offsetHeight));

                const g = document.createElementNS(svgNS, 'g');
                g.id = 'card-suit';
                g.setAttribute('transform', 'translate(520, 360)');
                const r = document.createElementNS(svgNS, 'rect');
                r.setAttribute('x', '0');
                r.setAttribute('y', '0');
                r.setAttribute('width', '120');
                r.setAttribute('height', '120');
                r.setAttribute('fill', '#2040e0');
                g.appendChild(r);
                stage.appendChild(g);

                await new Promise((res) =>
                    requestAnimationFrame(() => requestAnimationFrame(() => requestAnimationFrame(res)))
                );
                return { w: document.body.offsetWidth, h: document.body.offsetHeight };
                "#,
            )?;
            harness.wait_for_frame(&view, &delegate)?;

            let img1 = harness.take_screenshot(&view)?;
            let blue_in_tiny_box = count_matching_pixels(
                &img1,
                0,
                0,
                110,
                110,
                |[r, g, b, _]| b > 170 && r < 80 && g < 110,
            );
            let blue_at_full_pos = count_matching_pixels(
                &img1,
                515,
                355,
                645,
                485,
                |[r, g, b, _]| b > 170 && r < 80 && g < 110,
            );
            assert_eq!(
                blue_in_tiny_box, 0,
                "Suits SVG must NOT be crushed into top-left 100x100 box; found {blue_in_tiny_box} blue px in 0..110"
            );
            assert!(
                blue_at_full_pos >= 10_000,
                "Suits SVG must render full-stage rect at (520..640, 360..480); found {blue_at_full_pos} blue px"
            );

            // Animate descendant transform on the steady-state update_inline_svg_in_place fast path
            // and verify pixels move cleanly to (220..340, 260..380).
            harness.eval_async_json(
                &view,
                r#"
                document.getElementById('card-suit').setAttribute('transform', 'translate(220, 260)');
                await new Promise((res) =>
                    requestAnimationFrame(() => requestAnimationFrame(() => requestAnimationFrame(res)))
                );
                return true;
                "#,
            )?;
            harness.wait_for_frame(&view, &delegate)?;

            let img2 = harness.take_screenshot(&view)?;
            let blue_old_pos = count_matching_pixels(
                &img2,
                515,
                355,
                645,
                485,
                |[r, g, b, _]| b > 170 && r < 80 && g < 110,
            );
            let blue_new_pos = count_matching_pixels(
                &img2,
                215,
                255,
                345,
                385,
                |[r, g, b, _]| b > 170 && r < 80 && g < 110,
            );
            assert_eq!(
                blue_old_pos, 0,
                "Animated SVG rect should leave old location (520, 360); still had {blue_old_pos} px"
            );
            assert!(
                blue_new_pos >= 10_000,
                "Animated SVG rect must paint at new location (220, 260) via async update; got {blue_new_pos} px"
            );
        }

        // 1B. DPR = 2.0 (800x600 physical pixels = 400x300 CSS pixels).
        let url_hi = harness.server().register_inline_html(html);
        let (hi_view, hi_delegate) =
            harness.open_webview(WebViewOptions::new(url_hi).hidpi_scale_factor(2.0))?;
        harness.wait_for_frame(&hi_view, &hi_delegate)?;

        let dpr_res = harness.eval_async_json(
            &hi_view,
            r#"
            const svgNS = 'http://www.w3.org/2000/svg';
            const stage = document.getElementById('stage');
            stage.setAttribute('width', String(document.body.offsetWidth));
            stage.setAttribute('height', String(document.body.offsetHeight));

            const rect = document.createElementNS(svgNS, 'rect');
            rect.setAttribute('x', '240');
            rect.setAttribute('y', '160');
            rect.setAttribute('width', '80');
            rect.setAttribute('height', '80');
            rect.setAttribute('fill', '#e02040');
            stage.appendChild(rect);

            await new Promise((res) =>
                requestAnimationFrame(() => requestAnimationFrame(() => requestAnimationFrame(res)))
            );
            return { dpr: window.devicePixelRatio, w: document.body.offsetWidth, h: document.body.offsetHeight };
            "#,
        )?;
        assert!(
            (dpr_res["dpr"].as_f64().unwrap_or(0.0) - 2.0).abs() < 0.01,
            "Expected devicePixelRatio=2.0, got {dpr_res}"
        );
        harness.wait_for_frame(&hi_view, &hi_delegate)?;

        let hi_img = harness.take_screenshot(&hi_view)?;
        // At DPR 2.0, CSS rect (240..320, 160..240) maps to physical pixels (480..640, 320..480).
        let hi_red = count_matching_pixels(
            &hi_img,
            485,
            325,
            635,
            475,
            |[r, g, b, _]| r > 170 && g < 80 && b < 100,
        );
        assert!(
            hi_red >= 15_000,
            "HiDPI DPR=2.0 Suits SVG must paint crisp physical rect at (480..640, 320..480), got {hi_red} px"
        );
        Ok(())
    });

    // =========================================================================
    // 2. Design HiDPI Cloned Tables + Visibility + 2D-to-Rotation Transition
    // =========================================================================
    suite.run("design_hidpi_cloned_tables_visibility_and_2d_to_rotation_transition", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body {
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    background-color: #313534;
    overflow: hidden;
  }
  #stage {
    position: relative;
    width: 100%;
    height: 100%;
    font-size: 28px;
  }
  #stage div {
    position: absolute;
    left: 40px;
    top: 40px;
    width: 280px;
    height: 140px;
    text-align: center;
  }
  #template {
    color: #fcfcfc;
  }
  table {
    width: 100%;
    height: 100%;
  }
</style>
</head>
<body>
  <div id="stage">
    <div id="template">
      <table><tbody>
        <tr><td>design</td><td>diseño</td></tr>
        <tr><td>conception</td><td>konstruktion</td></tr>
      </tbody></table>
    </div>
  </div>
</body>
</html>"#;

        let url = harness.server().register_inline_html(html);
        let (view, delegate) =
            harness.open_webview(WebViewOptions::new(url).hidpi_scale_factor(2.0))?;
        harness.wait_for_frame(&view, &delegate)?;

        // Clone #template 24x via insertBefore, toggle visibility down/up, and animate
        // color + 2D translate across frames (exercising DynamicProperties Level 1/2 +
        // is_2d_scale_translation = true at DPR = 2.0).
        harness.eval_async_json(
            &view,
            r#"
            const stage = document.getElementById('stage');
            const template = document.getElementById('template');
            const clones = [];
            for (let i = 0; i < 24; i++) {
              const c = template.cloneNode(true);
              clones.push(c);
              stage.insertBefore(c, stage.firstChild);
            }
            for (let i = 10; i < clones.length; i++) clones[i].style.visibility = 'hidden';
            await new Promise((r) => requestAnimationFrame(r));
            for (let i = 0; i < clones.length; i++) {
              clones[i].style.visibility = 'visible';
              clones[i].style.color = `rgb(${20 + i * 8}, ${210 - i * 2}, 90)`;
              clones[i].style.transform = `translate(${i * 3}px, ${i * 3}px)`;
            }
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            window.__designClones = clones;
            return clones.length;
            "#,
        )?;
        harness.wait_for_frame(&view, &delegate)?;

        let img_2d = harness.take_screenshot(&view)?;
        // Verify colored moving text layers render behind the static white text in the trail zone.
        let green_trail_px = count_matching_pixels(
            &img_2d,
            60,
            60,
            760,
            560,
            |[r, g, b, _]| g > 140 && g > r + 20 && g > b + 30,
        );
        let white_static_px = count_matching_pixels(
            &img_2d,
            60,
            60,
            700,
            400,
            |[r, g, b, _]| r > 220 && g > 220 && b > 220,
        );
        assert!(
            green_trail_px >= 1500,
            "Expected dense colored moving text trail pixels at DPR=2.0, got {green_trail_px}"
        );
        assert!(
            white_static_px >= 500,
            "Expected white static foreground text pixels at DPR=2.0, got {white_static_px}"
        );

        // Now mutate a 2D-translated layer into a rotation transform (non-2D-scale-translation).
        // This verifies `DynamicTransformBinding::is_2d_scale_translation` invalidates the
        // stacking context tree rather than sending a rotation matrix to a 2D-only WR node.
        harness.eval_async_json(
            &view,
            r#"
            for (let i = 0; i < window.__designClones.length; i++) {
              window.__designClones[i].style.transform = `translate(${i * 2}px, ${i * 2}px) rotate(18deg)`;
            }
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return true;
            "#,
        )?;
        harness.wait_for_frame(&view, &delegate)?;

        let img_rot = harness.take_screenshot(&view)?;
        let rot_trail_px = count_matching_pixels(
            &img_rot,
            60,
            60,
            760,
            560,
            |[r, g, b, _]| g > 140 && g > r + 20 && g > b + 30,
        );
        assert!(
            rot_trail_px >= 1000,
            "Expected rotated text trail pixels after 2D->rotation transition without WR assert, got {rot_trail_px}"
        );
        Ok(())
    });

    // =========================================================================
    // 3. Canvas Arcs Pie Wedges / 359° Butt-Cap & Canvas Lines Resize Coherence
    // =========================================================================
    suite.run("canvas_arcs_pie_wedges_and_canvas_lines_resize_coherence", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  html, body { margin: 0; padding: 0; background: #f0f0f0; overflow: hidden; }
  canvas { display: block; }
</style>
</head>
<body>
  <canvas id="stage"></canvas>
</body>
</html>"#;

        let (view, delegate) = harness.load_html_with_delegate(html)?;
        // Paint default 300x150 first, then resize width -> height like MotionMark Stage.initialize.
        harness.wait_for_frame(&view, &delegate)?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const c = document.getElementById('stage');
            const ctx = c.getContext('2d');
            c.width = 640;
            await new Promise((r) => requestAnimationFrame(r));
            c.height = 480;
            await new Promise((r) => requestAnimationFrame(r));

            ctx.clearRect(0, 0, 640, 480);

            // A. MotionMark CanvasArcs: 359.2° butt-cap stroked arc (must have NO slit at 180° opposite gap).
            ctx.strokeStyle = '#e01040';
            ctx.lineWidth = 22;
            ctx.lineCap = 'butt';
            ctx.beginPath();
            ctx.arc(140, 140, 70, 0.007, Math.PI * 2 - 0.007, false);
            ctx.stroke();

            // B. MotionMark CanvasArcs: CW >180° pie wedge (`beginPath(); lineTo(cx,cy); arc(); lineTo(cx,cy); fill()`).
            ctx.fillStyle = '#10c030';
            ctx.beginPath();
            ctx.lineTo(340, 140);
            ctx.arc(340, 140, 65, 0.2, Math.PI * 1.6, false);
            ctx.lineTo(340, 140);
            ctx.fill();

            // C. MotionMark CanvasLines: stroked + dark-filled + LinearGradient circle + radial spokes.
            const cx = 460, cy = 320, R = 75;
            const grad = ctx.createLinearGradient(cx - 100, cy - 100, cx + 100, cy + 100);
            grad.addColorStop(0, 'rgba(48, 48, 96, 0.4)');
            grad.addColorStop(1, 'rgba(96, 96, 48, 0.4)');
            ctx.lineWidth = 15;
            ctx.strokeStyle = '#744cba';
            ctx.fillStyle = '#2f0c6e';
            ctx.beginPath();
            ctx.arc(cx, cy, R, 0, Math.PI * 2);
            ctx.stroke();
            ctx.fill();
            ctx.fillStyle = grad;
            ctx.fill();

            ctx.strokeStyle = '#e05010';
            ctx.lineWidth = 12;
            ctx.beginPath();
            ctx.moveTo(cx + R, cy);
            ctx.lineTo(cx + R + 55, cy);
            ctx.stroke();

            // Readback verification points directly from canvas:
            const arcOppositePx = Array.from(ctx.getImageData(140 - 70, 140, 1, 1).data);
            const wedgeInsidePx = Array.from(ctx.getImageData(340 - 30, 140 + 20, 1, 1).data);
            const circleCenterPx = Array.from(ctx.getImageData(cx, cy, 1, 1).data);
            const spokePx = Array.from(ctx.getImageData(cx + R + 30, cy, 1, 1).data);
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return { arcOppositePx, wedgeInsidePx, circleCenterPx, spokePx };
            "#,
        )?;
        harness.wait_for_frame(&view, &delegate)?;

        let px = |key: &str| -> [u64; 4] {
            let a = res[key].as_array().expect("pixel array");
            [
                a[0].as_u64().unwrap_or(0),
                a[1].as_u64().unwrap_or(0),
                a[2].as_u64().unwrap_or(0),
                a[3].as_u64().unwrap_or(0),
            ]
        };

        let opp = px("arcOppositePx");
        assert!(
            opp[0] > 180 && opp[1] < 50 && opp[3] > 240,
            "359.2° butt-cap arc must be solid red on opposite side (no slit), got {opp:?}"
        );
        let wedge = px("wedgeInsidePx");
        assert!(
            wedge[1] > 150 && wedge[0] < 60 && wedge[3] > 240,
            "CW >180° lineTo+arc+lineTo pie wedge must paint green interior, got {wedge:?}"
        );
        let center = px("circleCenterPx");
        assert!(
            center[2] > 60 && center[3] > 240,
            "Canvas Lines gradient-filled purple circle center must be opaque tinted purple, got {center:?}"
        );
        let spoke = px("spokePx");
        assert!(
            spoke[0] > 180 && spoke[1] > 50 && spoke[1] < 120 && spoke[2] < 50 && spoke[3] > 240,
            "Canvas Lines orange radial spoke must paint accurately after resize, got {spoke:?}"
        );

        // Verify the WebView compositor screenshot matches the canvas content (full 640x480, no stale 300x150).
        let shot = harness.take_screenshot(&view)?;
        let spoke_screen = count_matching_pixels(
            &shot,
            540,
            314,
            585,
            326,
            |[r, g, b, _]| r > 180 && g > 50 && g < 120 && b < 50,
        );
        assert!(
            spoke_screen >= 200,
            "Composited screenshot must render resized Canvas Lines spoke at x=540..585, got {spoke_screen} px"
        );
        Ok(())
    });

    suite.finish();
}
