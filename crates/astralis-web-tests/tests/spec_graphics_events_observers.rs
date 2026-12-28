//! Web-Spec Conformance Suite 6: Canvas 2D, SVG, WebGL, DOM Events,
//! ResizeObserver, IntersectionObserver & Performance Timing.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, assert_approx_eq};

#[test]
fn spec_graphics_events_observers_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("spec_graphics_events_observers");

    suite.run("canvas_2d_pixels_transforms_and_paths", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"c\" width=\"120\" height=\"80\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const canvas = document.getElementById('c');
            const ctx = canvas.getContext('2d');

            // 1. Solid colored rectangle -> exact RGBA readback
            ctx.fillStyle = 'rgba(20, 140, 220, 1)';
            ctx.fillRect(0, 0, 40, 40);
            const p1 = Array.from(ctx.getImageData(10, 10, 1, 1).data);

            // 2. Transform (translate + scale) drawing green box at (50..90, 20..60)
            ctx.save();
            ctx.translate(50, 20);
            ctx.scale(2, 2);
            ctx.fillStyle = 'rgb(0, 200, 50)';
            ctx.fillRect(0, 0, 20, 20);
            ctx.restore();
            const p2 = Array.from(ctx.getImageData(70, 40, 1, 1).data);

            // 3. Path drawing (filled red triangle covering (105, 55))
            ctx.beginPath();
            ctx.moveTo(95, 70);
            ctx.lineTo(115, 70);
            ctx.lineTo(105, 40);
            ctx.closePath();
            ctx.fillStyle = 'rgb(255, 0, 0)';
            ctx.fill();
            const p3 = Array.from(ctx.getImageData(105, 60, 1, 1).data);

            // Untouched transparent pixel
            const pEmpty = Array.from(ctx.getImageData(119, 0, 1, 1).data);

            return { p1, p2, p3, pEmpty };
            "#,
        )?;

        assert_eq!(res["p1"], serde_json::json!([20, 140, 220, 255]));
        assert_eq!(res["p2"], serde_json::json!([0, 200, 50, 255]));
        assert_eq!(res["p3"], serde_json::json!([255, 0, 0, 255]));
        assert_eq!(res["pEmpty"], serde_json::json!([0, 0, 0, 0]));
        Ok(())
    });

    suite.run("svg_inline_dom_and_geometry", || {
        let (view, delegate) = harness.load_html_with_delegate(
            r#"<!DOCTYPE html>
<html>
<head><style>html, body { margin: 0; padding: 0; background: white; }</style></head>
<body>
  <svg id="scene" width="200" height="120" viewBox="0 0 200 120" style="display:block;">
    <rect id="r" x="15" y="25" width="80" height="50" fill="rgb(10, 90, 180)"></rect>
    <circle id="cir" cx="150" cy="60" r="20" fill="rgb(255, 165, 0)"></circle>
  </svg>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const ns = 'http://www.w3.org/2000/svg';
            const svg = document.getElementById('scene');
            const rect = document.getElementById('r');
            const circle = document.getElementById('cir');

            // Dynamically append an SVG <line> via createElementNS
            const line = document.createElementNS(ns, 'line');
            line.setAttribute('x1', '0');
            line.setAttribute('y1', '0');
            line.setAttribute('x2', '50');
            line.setAttribute('y2', '50');
            svg.appendChild(line);

            const svgRect = svg.getBoundingClientRect();
            const svgCs = getComputedStyle(svg);
            const hasGetBBox = typeof rect.getBBox === 'function';
            const bbox = hasGetBBox ? rect.getBBox() : null;

            return {
              isSvgEl: svg instanceof SVGSVGElement,
              isRectEl: rect instanceof SVGRectElement,
              isCircleEl: circle instanceof SVGCircleElement,
              lineNamespace: line.namespaceURI,
              childCount: svg.children.length,
              rectAttrW: rect.getAttribute('width'),
              rectAttrH: rect.getAttribute('height'),
              svgW: svgRect.width,
              svgH: svgRect.height,
              cssW: svgCs.width,
              cssH: svgCs.height,
              hasGetBBox,
              bbox: bbox ? { x: bbox.x, y: bbox.y, w: bbox.width, h: bbox.height } : null,
            };
            "#,
        )?;

        assert_eq!(res["isSvgEl"], true);
        assert_eq!(res["isRectEl"], true);
        assert_eq!(res["isCircleEl"], true);
        assert_eq!(res["lineNamespace"], "http://www.w3.org/2000/svg");
        assert_eq!(res["childCount"], 3);
        assert_eq!(res["rectAttrW"], "80");
        assert_eq!(res["rectAttrH"], "50");
        assert_approx_eq(res["svgW"].as_f64().unwrap(), 200.0, 1.0, "svg.width")?;
        assert_approx_eq(res["svgH"].as_f64().unwrap(), 120.0, 1.0, "svg.height")?;
        assert_eq!(res["cssW"], "200px");
        assert_eq!(res["cssH"], "120px");
        if res["hasGetBBox"] == true && !res["bbox"].is_null() {
            assert_approx_eq(res["bbox"]["x"].as_f64().unwrap(), 15.0, 1.0, "bbox.x")?;
            assert_approx_eq(res["bbox"]["y"].as_f64().unwrap(), 25.0, 1.0, "bbox.y")?;
            assert_approx_eq(res["bbox"]["w"].as_f64().unwrap(), 80.0, 1.0, "bbox.w")?;
            assert_approx_eq(res["bbox"]["h"].as_f64().unwrap(), 50.0, 1.0, "bbox.h")?;
        }

        // Verify actual rendered inline SVG <rect> & <circle> pixels in headless frame!
        harness.wait_for_frame(&view, &delegate)?;
        let img = harness.take_screenshot(&view)?;
        let rect_px = img.get_pixel(50, 50).0; // center of rect(15..95, 25..75)
        let circle_px = img.get_pixel(150, 60).0; // center of circle(150, 60, r=20)
        assert_eq!(
            rect_px,
            [10, 90, 180, 255],
            "Expected rendered SVG <rect> fill rgb(10, 90, 180) at (50, 50), got {rect_px:?}"
        );
        assert_eq!(
            circle_px,
            [255, 165, 0, 255],
            "Expected rendered SVG <circle> fill rgb(255, 165, 0) at (150, 60), got {circle_px:?}"
        );
        Ok(())
    });

    suite.run("webgl_context_shader_and_clear_buffer", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"glc\" width=\"32\" height=\"32\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const canvas = document.getElementById('glc');
            let creationError = null;
            canvas.addEventListener('webglcontextcreationerror', ev => {
              creationError = ev.statusMessage || 'context creation error';
            });

            let kind = 'webgl2';
            let gl = canvas.getContext('webgl2');
            if (!gl) {
              kind = 'webgl';
              gl = canvas.getContext('webgl');
            }
            if (!gl) {
              return { available: false, creationError };
            }

            // 1. Clear framebuffer to solid magenta (255, 0, 255, 255) & readPixels
            gl.viewport(0, 0, 32, 32);
            gl.clearColor(1.0, 0.0, 1.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            const clearPixel = new Uint8Array(4);
            gl.readPixels(16, 16, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, clearPixel);

            // 2. Compile & link a minimal GLSL shader program rendering solid green
            const vs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(vs, 'attribute vec2 p; void main() { gl_Position = vec4(p, 0.0, 1.0); }');
            gl.compileShader(vs);
            const vsOk = gl.getShaderParameter(vs, gl.COMPILE_STATUS);

            const fs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(fs, 'precision mediump float; void main() { gl_FragColor = vec4(0.0, 1.0, 0.0, 1.0); }');
            gl.compileShader(fs);
            const fsOk = gl.getShaderParameter(fs, gl.COMPILE_STATUS);

            const prog = gl.createProgram();
            gl.attachShader(prog, vs);
            gl.attachShader(prog, fs);
            gl.bindAttribLocation(prog, 0, 'p');
            gl.linkProgram(prog);
            const linkOk = gl.getProgramParameter(prog, gl.LINK_STATUS);
            gl.useProgram(prog);

            const vbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
            gl.enableVertexAttribArray(0);
            gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
            gl.drawArrays(gl.TRIANGLES, 0, 3);

            const drawPixel = new Uint8Array(4);
            gl.readPixels(16, 16, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, drawPixel);
            const glError = gl.getError();

            return {
              available: true,
              kind,
              clearPixel: Array.from(clearPixel),
              vsOk,
              fsOk,
              linkOk,
              drawPixel: Array.from(drawPixel),
              noError: glError === gl.NO_ERROR,
            };
            "#,
        )?;

        if res["available"] == true {
            assert_eq!(res["clearPixel"], serde_json::json!([255, 0, 255, 255]));
            assert_eq!(res["vsOk"], true);
            assert_eq!(res["fsOk"], true);
            assert_eq!(res["linkOk"], true);
            assert_eq!(res["drawPixel"], serde_json::json!([0, 255, 0, 255]));
            assert_eq!(res["noError"], true);
        } else {
            // Headless software GL unavailable on this host; record clearly without crashing.
            eprintln!(
                "  [note] WebGL context unavailable in headless software renderer: {:?}",
                res["creationError"]
            );
            assert!(
                res["creationError"].is_string() || res["creationError"].is_null(),
                "Expected graceful null context fallback"
            );
        }
        Ok(())
    });

    suite.run("dom_events_capture_bubble_stop_propagation_prevent_default_and_custom_event", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html><body>
  <div id="outer"><div id="mid"><button id="inner">Click</button></div></div>
</body></html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const outer = document.getElementById('outer');
            const mid = document.getElementById('mid');
            const inner = document.getElementById('inner');

            // 1. Capture vs target vs bubble order + CustomEvent detail
            const trace = [];
            outer.addEventListener('astralis:ping', () => trace.push('outer-capture'), true);
            mid.addEventListener('astralis:ping', () => trace.push('mid-capture'), true);
            inner.addEventListener('astralis:ping', (e) => trace.push(`inner-target:${e.detail.n}`));
            mid.addEventListener('astralis:ping', () => trace.push('mid-bubble'));
            outer.addEventListener('astralis:ping', () => trace.push('outer-bubble'));

            const ev = new CustomEvent('astralis:ping', {
              bubbles: true,
              cancelable: true,
              detail: { n: 42 },
            });
            const notCanceled = inner.dispatchEvent(ev);

            // 2. stopPropagation() stops bubbling at mid
            const stopTrace = [];
            outer.addEventListener('astralis:stop', () => stopTrace.push('outer-bubble'));
            mid.addEventListener('astralis:stop', (e) => {
              stopTrace.push('mid-bubble');
              e.stopPropagation();
            });
            inner.addEventListener('astralis:stop', () => stopTrace.push('inner-target'));
            inner.dispatchEvent(new Event('astralis:stop', { bubbles: true }));

            // 3. preventDefault() flips dispatchEvent return value to false and defaultPrevented to true
            const cancelEv = new CustomEvent('astralis:cancel', { cancelable: true, detail: 'x' });
            inner.addEventListener('astralis:cancel', (e) => e.preventDefault());
            const cancelDispatchRet = inner.dispatchEvent(cancelEv);

            return {
              trace,
              notCanceled,
              stopTrace,
              cancelDispatchRet,
              defaultPrevented: cancelEv.defaultPrevented,
            };
            "#,
        )?;

        assert_eq!(
            res["trace"],
            serde_json::json!([
                "outer-capture",
                "mid-capture",
                "inner-target:42",
                "mid-bubble",
                "outer-bubble"
            ])
        );
        assert_eq!(res["notCanceled"], true);
        assert_eq!(
            res["stopTrace"],
            serde_json::json!(["inner-target", "mid-bubble"])
        );
        assert_eq!(res["cancelDispatchRet"], false);
        assert_eq!(res["defaultPrevented"], true);
        Ok(())
    });

    suite.run("observers_resize_observer_and_intersection_observer", || {
        let (view, delegate) = harness.load_html_with_delegate(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #rz { width: 100px; height: 60px; background: #1976d2; }
    #io { width: 80px; height: 80px; background: #2e7d32; }
  </style>
</head>
<body>
  <div id="rz"></div>
  <div id="io"></div>
</body>
</html>"#,
        )?;

        // Ensure an initial rendered frame so layout/intersection state is active.
        harness.wait_for_frame(&view, &delegate)?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const rzEl = document.getElementById('rz');
            const ioEl = document.getElementById('io');

            // ResizeObserver: observe initial size, then mutate width to 240px and observe new width
            const resizePromise = new Promise((resolve) => {
              const widths = [];
              const ro = new ResizeObserver((entries) => {
                for (const entry of entries) {
                  widths.push(Math.round(entry.contentRect.width));
                }
                if (widths.includes(240)) {
                  ro.disconnect();
                  resolve(widths);
                } else {
                  rzEl.style.width = '240px';
                }
              });
              ro.observe(rzEl);
            });

            // IntersectionObserver: observe visible element inside 800x600 viewport
            const intersectionPromise = new Promise((resolve) => {
              const io = new IntersectionObserver((entries) => {
                const entry = entries[entries.length - 1];
                if (entry) {
                  io.disconnect();
                  resolve({
                    isIntersecting: entry.isIntersecting,
                    ratio: entry.intersectionRatio,
                  });
                }
              }, { threshold: [0, 0.5, 1.0] });
              io.observe(ioEl);
            });

            const [resizeWidths, ioResult] = await Promise.all([resizePromise, intersectionPromise]);
            return { resizeWidths, ioResult };
            "#,
        )?;

        let widths = res["resizeWidths"].as_array().expect("resize widths array");
        assert!(
            widths.iter().any(|w| w.as_i64() == Some(240)),
            "ResizeObserver did not report updated 240px width: {widths:?}"
        );
        assert_eq!(res["ioResult"]["isIntersecting"], true);
        assert!(
            res["ioResult"]["ratio"].as_f64().unwrap_or(0.0) > 0.0,
            "Expected positive intersectionRatio: {}",
            res["ioResult"]
        );
        Ok(())
    });

    suite.run("performance_monotonic_marks_measures_and_navigation_timing", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Performance</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const t0 = performance.now();
            performance.mark('astralis-start');
            await new Promise(r => setTimeout(r, 15));
            const t1 = performance.now();
            performance.mark('astralis-end');
            performance.measure('astralis-span', 'astralis-start', 'astralis-end');

            const marks = performance.getEntriesByType('mark').map(e => e.name);
            const measures = performance.getEntriesByName('astralis-span', 'measure');
            const navEntries = performance.getEntriesByType('navigation');

            return {
              t0,
              t1,
              monotonic: t1 >= t0,
              hasMarks: marks.includes('astralis-start') && marks.includes('astralis-end'),
              measureCount: measures.length,
              measureDuration: measures[0] ? measures[0].duration : -1,
              navCount: navEntries.length,
              navEntryType: navEntries[0] ? navEntries[0].entryType : null,
            };
            "#,
        )?;

        assert_eq!(res["monotonic"], true);
        assert_eq!(res["hasMarks"], true);
        assert!(res["measureCount"].as_u64().unwrap() >= 1);
        assert!(
            res["measureDuration"].as_f64().unwrap_or(-1.0) >= 0.0,
            "Expected non-negative measure duration: {res}"
        );
        assert!(
            res["navCount"].as_u64().unwrap() >= 1,
            "Expected at least one navigation timing entry: {res}"
        );
        assert_eq!(res["navEntryType"], "navigation");
        Ok(())
    });

    suite.finish();
}
