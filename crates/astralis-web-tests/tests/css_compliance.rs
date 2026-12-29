//! CSS Compliance & Regression Test Suite.
//!
//! Covers:
//! 1. Exact regressions for the WebAssembly Feature Status page (`webassembly.org/features/`):
//!    - ViewBox-only SVG `<img>` (`max-width: 100%; max-height: 26px; height: auto;`) inside
//!      block, flex, and CSS Grid (`display: contents`, `width: min-content; min-width: 100%`)
//!    - Inline `<svg viewBox="0 0 24 24"><path .../></svg>` inside `.icon` with `width: auto; height: 100%`
//!      and inherited CSS `fill`, verified via both `getBoundingClientRect()` and live screenshot pixels
//!    - HTML `<table>` (`colspan`, `rowspan`, `table-layout: fixed`/`auto`, `border-collapse`) and
//!      CSS Grid (`display: contents`, `grid-column: 1 / -1`, `minmax()`, `fr`, `repeat(calc(...), 1fr)`, `subgrid`)
//! 2. Broad CSS specification coverage:
//!    - Flexbox, CSS Grid, Positioning & Stacking Contexts, Box Model & Margin Collapsing,
//!      Selectors Level 4, Cascade Layers / Custom Properties / Math / Color / Media / Supports,
//!      and Transforms / Opacity / Border-Radius / Overflow / Filter / Clip-Path.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, assert_approx_eq};
use http::StatusCode;

/// Minimal valid `viewBox="0 0 512 512"` SVG with NO `width` or `height` attributes.
const SVG_512_DATA_URI: &str = "data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20512%20512%22%3E%3Crect%20width%3D%22512%22%20height%3D%22512%22%20fill%3D%22%23e66000%22%2F%3E%3Ccircle%20cx%3D%22256%22%20cy%3D%22256%22%20r%3D%22180%22%20fill%3D%22%23ffcb00%22%2F%3E%3C%2Fsvg%3E";

/// Minimal valid `viewBox="0 0 441 441"` SVG (matching Deno logo aspect/viewBox) with NO `width`/`height`.
const SVG_441_DATA_URI: &str = "data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20441%20441%22%3E%3Crect%20width%3D%22441%22%20height%3D%22441%22%20fill%3D%22%23111111%22%2F%3E%3C%2Fsvg%3E";

/// Minimal valid `viewBox="0 0 100 100"` SVG (matching Chrome logo) with NO `width`/`height`.
const SVG_100_DATA_URI: &str = "data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20100%20100%22%3E%3Ccircle%20cx%3D%2250%22%20cy%3D%2250%22%20r%3D%2245%22%20fill%3D%22%234285f4%22%2F%3E%3C%2Fsvg%3E";

/// Minimal valid non-square `viewBox="0 0 94 107"` SVG (matching Node.js logo) with NO `width`/`height`.
const SVG_94X107_DATA_URI: &str = "data:image/svg+xml;charset=utf-8,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2094%20107%22%3E%3Crect%20width%3D%2294%22%20height%3D%22107%22%20fill%3D%22%23339933%22%2F%3E%3C%2Fsvg%3E";

/// Helper JS snippet that waits for all `<img>` elements in the document to finish loading/decoding.
const WAIT_FOR_IMAGES_JS: &str = r#"
const imgs = Array.from(document.querySelectorAll('img'));
await Promise.all(imgs.map((img) => {
  if (img.complete) return Promise.resolve();
  return new Promise((resolve) => {
    img.addEventListener('load', resolve, { once: true });
    img.addEventListener('error', resolve, { once: true });
    setTimeout(resolve, 2000);
  });
}));
await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
"#;

#[test]
fn css_compliance_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("css_compliance");

    // -------------------------------------------------------------------------
    // 1. WebAssembly Feature Status Page Regression Tests
    // -------------------------------------------------------------------------

    suite.run("regression_wasm_features_viewbox_only_svg_img_block_and_flex", || {
        let html = format!(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body {{ margin: 0; padding: 0; }}
    .block-box {{ width: 240px; }}
    .flex-box {{ display: flex; align-items: center; gap: 12px; width: 240px; }}
    .inline-grid-box {{ display: inline-grid; justify-items: center; }}
    img.logo {{
      max-width: 100%;
      max-height: 26px;
      height: auto;
      display: block;
    }}
  </style>
</head>
<body>
  <div class="block-box">
    <img id="block-sq" class="logo" src="{SVG_512_DATA_URI}" alt="512-sq">
    <img id="block-rect" class="logo" src="{SVG_94X107_DATA_URI}" alt="94x107">
  </div>
  <div class="flex-box">
    <img id="flex-sq" class="logo" src="{SVG_512_DATA_URI}" alt="flex-512-sq">
    <img id="flex-rect" class="logo" src="{SVG_94X107_DATA_URI}" alt="flex-94x107">
  </div>
  <div class="inline-grid-box">
    <img id="igrid-sq" class="logo" src="{SVG_512_DATA_URI}" alt="igrid-512-sq">
  </div>
</body>
</html>"#
        );

        let view = harness.load_html(&html)?;
        let res = harness.eval_async_json(
            &view,
            &format!(
                r#"
                {WAIT_FOR_IMAGES_JS}
                const measure = (id) => {{
                  const el = document.getElementById(id);
                  const r = el.getBoundingClientRect();
                  return {{ w: r.width, h: r.height, complete: el.complete }};
                }};
                return {{
                  blockSq: measure('block-sq'),
                  blockRect: measure('block-rect'),
                  flexSq: measure('flex-sq'),
                  flexRect: measure('flex-rect'),
                  igridSq: measure('igrid-sq'),
                }};
                "#
            ),
        )?;

        // Square 512x512 viewBox-only SVG clamped by max-height: 26px -> MUST be ~26x26 (1:1 aspect ratio)
        for key in ["blockSq", "flexSq", "igridSq"] {
            let w = res[key]["w"].as_f64().unwrap();
            let h = res[key]["h"].as_f64().unwrap();
            assert_approx_eq(h, 26.0, 2.0, &format!("{key}.height"))?;
            assert_approx_eq(w, 26.0, 2.0, &format!("{key}.width (1:1 aspect ratio preserved)"))?;
        }

        // Non-square 94x107 viewBox-only SVG clamped by max-height: 26px -> width = 26 * (94/107) ≈ 22.84px
        let expected_w = 26.0 * (94.0 / 107.0);
        for key in ["blockRect", "flexRect"] {
            let w = res[key]["w"].as_f64().unwrap();
            let h = res[key]["h"].as_f64().unwrap();
            assert_approx_eq(h, 26.0, 2.0, &format!("{key}.height"))?;
            assert_approx_eq(
                w,
                expected_w,
                2.0,
                &format!("{key}.width (94:107 aspect ratio preserved)"),
            )?;
        }

        Ok(())
    });

    suite.run("regression_wasm_features_css_grid_table_display_contents_and_svg_logos", || {
        // Also serve one viewBox-only SVG over HTTP to mirror live webassembly.org assets.
        let http_svg_url = harness.server().register_route(
            "/assets/firefox-512.svg",
            StatusCode::OK,
            "image/svg+xml",
            Vec::new(),
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><circle cx="256" cy="256" r="240" fill="#ff7139"/></svg>"##.to_vec(),
        );

        let html = format!(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body {{ margin: 0; padding: 0; font-size: 16px; }}
    #feature-table {{
      display: grid;
      width: min-content;
      min-width: 100%;
      grid-template-columns: minmax(12rem, 2fr) repeat(4, 1fr);
      border-collapse: collapse;
    }}
    #feature-table thead,
    #feature-table tbody,
    #feature-table tr,
    #feature-table td {{
      display: contents;
    }}
    #feature-table th,
    #feature-table td > div {{
      padding: 4px;
      box-sizing: border-box;
    }}
    #feature-table th > * {{
      display: inline-grid;
      justify-items: center;
    }}
    #feature-table th img {{
      max-width: 100%;
      max-height: 26px;
      height: auto;
      margin: 2px 0 4px;
    }}
    #feature-table .banner-th {{
      grid-column: 1 / -1;
      text-align: center;
      background: #223;
      color: #fff;
    }}
  </style>
</head>
<body>
  <table id="feature-table">
    <thead>
      <tr>
        <th id="th-feat">Feature</th>
        <th id="th-chrome"><div><img id="img-chrome" src="{SVG_100_DATA_URI}" alt="Chrome"><span>Chrome</span></div></th>
        <th id="th-firefox"><div><img id="img-firefox" src="{SVG_512_DATA_URI}" alt="Firefox"><span>Firefox</span></div></th>
        <th id="th-firefox-http"><div><img id="img-firefox-http" src="{http_svg_url}" alt="FirefoxHTTP"><span>FF-HTTP</span></div></th>
        <th id="th-deno"><div><img id="img-deno" src="{SVG_441_DATA_URI}" alt="Deno"><span>Deno</span></div></th>
      </tr>
      <tr>
        <th id="banner" class="banner-th">Phase 5 - The Feature is Standardized</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <th id="row-feat">Fixed-width SIMD</th>
        <td><div id="c1">yes</div></td>
        <td><div id="c2">yes</div></td>
        <td><div id="c3">yes</div></td>
        <td><div id="c4">yes</div></td>
      </tr>
    </tbody>
  </table>
</body>
</html>"#
        );

        let view = harness.load_html(&html)?;
        let res = harness.eval_async_json(
            &view,
            &format!(
                r#"
                {WAIT_FOR_IMAGES_JS}
                const rect = (id) => {{
                  const r = document.getElementById(id).getBoundingClientRect();
                  return {{ x: r.x, y: r.y, w: r.width, h: r.height }};
                }};
                return {{
                  viewportW: window.innerWidth,
                  table: rect('feature-table'),
                  banner: rect('banner'),
                  thFeat: rect('th-feat'),
                  thChrome: rect('th-chrome'),
                  thFirefox: rect('th-firefox'),
                  thFirefoxHttp: rect('th-firefox-http'),
                  thDeno: rect('th-deno'),
                  imgChrome: rect('img-chrome'),
                  imgFirefox: rect('img-firefox'),
                  imgFirefoxHttp: rect('img-firefox-http'),
                  imgDeno: rect('img-deno'),
                  rowFeat: rect('row-feat'),
                  c1: rect('c1'),
                  c2: rect('c2'),
                  c3: rect('c3'),
                  c4: rect('c4'),
                }};
                "#
            ),
        )?;

        let viewport_w = res["viewportW"].as_f64().unwrap();
        let table_w = res["table"]["w"].as_f64().unwrap();

        // Every logo image MUST be ~26x26 (aspect ratio 1:1 preserved within ±2px)
        for img_key in ["imgChrome", "imgFirefox", "imgFirefoxHttp", "imgDeno"] {
            let w = res[img_key]["w"].as_f64().unwrap();
            let h = res[img_key]["h"].as_f64().unwrap();
            assert_approx_eq(h, 26.0, 2.0, &format!("{img_key}.height"))?;
            assert_approx_eq(w, 26.0, 2.0, &format!("{img_key}.width"))?;
        }

        // Grid table MUST NOT blow up to 512px/441px intrinsic SVG widths!
        assert_approx_eq(
            table_w,
            viewport_w,
            4.0,
            "table width should fit viewport (not blow up to 512px SVG intrinsic width)",
        )?;
        for th_key in ["thChrome", "thFirefox", "thFirefoxHttp", "thDeno"] {
            let col_w = res[th_key]["w"].as_f64().unwrap();
            assert!(
                col_w < 200.0 && col_w > 60.0,
                "Expected compact 1fr column width for {th_key} (not blown up to 512px), got {col_w}"
            );
        }

        // Banner with grid-column: 1 / -1 spans full table width
        assert_approx_eq(
            res["banner"]["w"].as_f64().unwrap(),
            table_w,
            4.0,
            "banner grid-column: 1 / -1 full width",
        )?;

        // Data row cells via `display: contents` align horizontally on the same row and under header columns
        let row_y = res["c1"]["y"].as_f64().unwrap();
        for cell_key in ["c2", "c3", "c4"] {
            assert_approx_eq(
                res[cell_key]["y"].as_f64().unwrap(),
                row_y,
                2.0,
                &format!("{cell_key} shares row y"),
            )?;
        }
        assert_approx_eq(
            res["c1"]["x"].as_f64().unwrap(),
            res["thChrome"]["x"].as_f64().unwrap(),
            2.0,
            "c1 aligns under Chrome header",
        )?;
        assert_approx_eq(
            res["c2"]["x"].as_f64().unwrap(),
            res["thFirefox"]["x"].as_f64().unwrap(),
            2.0,
            "c2 aligns under Firefox header",
        )?;
        Ok(())
    });

    suite.run("regression_wasm_features_inline_svg_icons_and_inherited_fill", || {
        // Exact structure from webassembly.org/features/ feature-table.html:
        // `.icon { width: 20px; height: 20px; }`, `svg { width: auto; height: 100%; }`,
        // CSS `fill` inherited from parent status class onto `<svg>` + `<path>`,
        // plus `<template>`-cloned inline `<svg>` and negative-viewBox `background-image` icon.
        let ext_svg_url = harness.server().register_route(
            "/assets/external-neg-vb.svg",
            StatusCode::OK,
            "image/svg+xml",
            Vec::new(),
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 -960 960 960"><path fill="#1464b4" d="M80 -880 H880 V-80 H80 Z"/></svg>"##.to_vec(),
        );

        let html = format!(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body {{ margin: 0; padding: 0; background: rgb(255, 255, 255); }}
    .strip {{ display: flex; gap: 20px; padding: 10px; }}
    .status-yes {{ fill: rgb(61, 78, 62); color: rgb(61, 78, 62); }}
    .status-no  {{ fill: rgb(180, 40, 40); color: rgb(180, 40, 40); }}
    .status-cur {{ color: rgb(20, 90, 200); fill: currentColor; }}
    .status-tpl {{ fill: rgb(140, 50, 160); color: rgb(140, 50, 160); }}
    .icon {{ width: 20px; height: 20px; }}
    .icon svg {{ width: auto; height: 100%; display: block; }}
    .ext-bg {{
      width: 20px;
      height: 20px;
      background-image: url('{ext_svg_url}');
      background-size: contain;
      background-repeat: no-repeat;
    }}
  </style>
</head>
<body>
  <template id="icon-tpl">
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
      <path d="M2 2 H22 V22 H2 Z"/>
    </svg>
  </template>
  <div class="strip">
    <div class="cell status-yes">
      <div class="icon">
        <svg id="svg-yes" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
          <path d="M2 2 H22 V22 H2 Z"/>
        </svg>
      </div>
    </div>
    <div class="cell status-no">
      <div class="icon">
        <svg id="svg-no" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
          <path d="M2 2 H22 V22 H2 Z"/>
        </svg>
      </div>
    </div>
    <div class="cell status-cur">
      <div class="icon">
        <svg id="svg-cur" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
          <path d="M2 2 H22 V22 H2 Z"/>
        </svg>
      </div>
    </div>
    <div class="cell status-tpl">
      <div class="icon" id="tpl-slot"></div>
    </div>
    <div id="ext-bg" class="ext-bg"></div>
  </div>
</body>
</html>"#
        );

        let (view, delegate) = harness.load_html_with_delegate(&html)?;

        let res = harness.eval_json(
            &view,
            r#"
            // Clone the <svg> from <template> (exact pattern used by webassembly.org/features/)
            const tpl = document.getElementById('icon-tpl');
            const cloned = document.importNode(tpl.content, true);
            const clonedSvg = cloned.querySelector('svg');
            clonedSvg.id = 'svg-tpl';
            document.getElementById('tpl-slot').appendChild(cloned);

            const info = (id) => {
              const el = document.getElementById(id);
              const r = el.getBoundingClientRect();
              const cs = getComputedStyle(el);
              return {
                x: r.x,
                y: r.y,
                w: r.width,
                h: r.height,
                fill: cs.fill,
              };
            };
            return {
              yes: info('svg-yes'),
              no: info('svg-no'),
              cur: info('svg-cur'),
              tpl: info('svg-tpl'),
              extBg: info('ext-bg'),
            };
            "#,
        )?;

        // 1. Bounding rects must all be ~20x20 (including <template>-cloned SVG preserving viewBox!)
        for key in ["yes", "no", "cur", "tpl", "extBg"] {
            assert_approx_eq(
                res[key]["w"].as_f64().unwrap(),
                20.0,
                2.0,
                &format!("inline/bg svg {key}.width"),
            )?;
            assert_approx_eq(
                res[key]["h"].as_f64().unwrap(),
                20.0,
                2.0,
                &format!("inline/bg svg {key}.height"),
            )?;
        }

        // 2. Render frame and verify actual RGBA pixels inside every 20x20 SVG icon!
        // Inline <svg> goes through serialize -> image_cache decode -> tiny_skia rasterize -> paint,
        // so pump frames briefly until pixels are committed (bounded to ~2s).
        let checks: [(&str, [u8; 3]); 5] = [
            ("yes", [61, 78, 62]),
            ("no", [180, 40, 40]),
            ("cur", [20, 90, 200]),
            ("tpl", [140, 50, 160]),
            ("extBg", [20, 100, 180]),
        ];

        let mut img = {
            harness.wait_for_frame(&view, &delegate)?;
            harness.take_screenshot(&view)?
        };
        let all_non_white = |shot: &servo::RgbaImage| -> bool {
            checks.iter().all(|(key, _)| {
                let cx = (res[key]["x"].as_f64().unwrap() + res[key]["w"].as_f64().unwrap() / 2.0)
                    .round() as u32;
                let cy = (res[key]["y"].as_f64().unwrap() + res[key]["h"].as_f64().unwrap() / 2.0)
                    .round() as u32;
                shot.get_pixel(cx, cy).0 != [255, 255, 255, 255]
            })
        };
        for _ in 0..10 {
            if all_non_white(&img) {
                break;
            }
            harness.spin_for(std::time::Duration::from_millis(80));
            harness.wait_for_frame(&view, &delegate)?;
            img = harness.take_screenshot(&view)?;
        }

        for (key, expected_rgb) in checks {
            let cx = (res[key]["x"].as_f64().unwrap() + res[key]["w"].as_f64().unwrap() / 2.0)
                .round() as u32;
            let cy = (res[key]["y"].as_f64().unwrap() + res[key]["h"].as_f64().unwrap() / 2.0)
                .round() as u32;
            let px = img.get_pixel(cx, cy).0;
            assert_ne!(
                px,
                [255, 255, 255, 255],
                "SVG icon `{key}` at ({cx}, {cy}) rendered blank white instead of expected fill {expected_rgb:?}!"
            );
            let dr = (px[0] as i32 - expected_rgb[0] as i32).abs();
            let dg = (px[1] as i32 - expected_rgb[1] as i32).abs();
            let db = (px[2] as i32 - expected_rgb[2] as i32).abs();
            assert!(
                dr <= 5 && dg <= 5 && db <= 5 && px[3] == 255,
                "SVG icon `{key}` at ({cx}, {cy}): expected fill ~{expected_rgb:?}, got {px:?}"
            );
        }
        Ok(())
    });

    suite.run("regression_speedometer_inline_svg_scatter_plot_colors_text_and_dynamic_restyle", || {
        // Exact Speedometer 3.1 scatter-plot structure:
        // - depth-3 `<rect>` under `<g class="values"><g class="percentile blue">`
        // - depth-2 `<use href="#marker" class="marker orange">` referencing `<defs><g id="marker"><circle/>`
        // - depth-2 `<line class="axis">` styled via external CSS `stroke`
        // - depth-2 `<text>` styled via CSS `font-size`, `fill: var(--foreground)`, `dominant-baseline: hanging`
        // - descendant `display: none` hiding `<text class="hidden-label">`
        // - `<defs><linearGradient><stop stop-color="#00cc44">` presentation attribute preserved
        // - dynamic `innerHTML` into `display: none` container -> reveal -> dynamic `fill` class toggle
        let html = r##"<!DOCTYPE html>
<html>
<head>
  <style>
    :root { --foreground: rgb(235, 235, 235); }
    html, body {
      margin: 0;
      padding: 0;
      background: rgb(30, 30, 30);
      color: var(--foreground);
      font-family: "Helvetica Neue", Helvetica, Verdana, sans-serif;
    }
    svg.scatter-plot {
      display: block;
      width: 320px;
      height: 200px;
    }
    .scatter-plot text {
      font-size: 14px;
      fill: var(--foreground);
      dominant-baseline: hanging;
    }
    .scatter-plot text.hidden-label {
      display: none;
    }
    .scatter-plot .axis {
      stroke: #aaaaaa;
      stroke-width: 4px;
    }
    .scatter-plot .marker {
      stroke-width: 0px;
      opacity: 0.8;
      fill: currentColor;
    }
    .scatter-plot .percentile {
      fill: currentColor;
      fill-opacity: 0.5;
      stroke-width: 0px;
    }
    .chart .blue { color: #5b9aff; stroke: #5b9aff; }
    .chart .orange { color: #ff9900; stroke: #ff9900; }
    .chart .fill-magenta { fill: #dd22cc; fill-opacity: 1; }
    #dyn-wrap { display: none; }
    svg.dyn-chart {
      display: block;
      width: 120px;
      height: 60px;
    }
  </style>
</head>
<body>
  <svg id="static-plot" class="scatter-plot chart" width="320" height="200" viewBox="0 0 320 200">
    <defs>
      <g id="marker"><circle r="14"/></g>
      <linearGradient id="grad">
        <stop offset="0%" stop-color="#00cc44"/>
        <stop offset="100%" stop-color="#00cc44"/>
      </linearGradient>
    </defs>
    <g class="values">
      <g class="percentile blue">
        <rect x="20" y="20" width="80" height="60"/>
      </g>
      <use href="#marker" class="marker orange" x="150" y="50"/>
      <rect x="220" y="20" width="80" height="60" fill="url(#grad)"/>
    </g>
    <g class="horizontal-axis">
      <line class="axis" x1="20" y1="110" x2="300" y2="110"/>
      <text x="20" y="130">SPEEDOMETER 3.1</text>
      <text class="hidden-label" x="20" y="170">HIDDEN</text>
    </g>
  </svg>
  <div id="dyn-wrap"></div>
</body>
</html>"##;

        let (view, delegate) = harness.load_html_with_delegate(html)?;

        // Inject dynamic SVG while container is `display: none`, then reveal it.
        harness.eval_json(
            &view,
            r#"
            const wrap = document.getElementById('dyn-wrap');
            wrap.innerHTML = `
              <svg id="dyn-plot" class="scatter-plot chart dyn-chart" width="120" height="60" viewBox="0 0 120 60">
                <g class="values">
                  <g id="dyn-group" class="percentile blue">
                    <rect x="10" y="10" width="100" height="40"/>
                  </g>
                </g>
              </svg>`;
            wrap.style.display = 'block';
            return { ok: true };
            "#,
        )?;

        let mut img = {
            harness.wait_for_frame(&view, &delegate)?;
            harness.take_screenshot(&view)?
        };
        // Pump briefly for async SVG rasterization to commit both SVGs.
        for _ in 0..12 {
            let p_rect = img.get_pixel(60, 50).0;
            let p_dyn = img.get_pixel(60, 230).0;
            if p_rect != [30, 30, 30, 255] && p_dyn != [30, 30, 30, 255] {
                break;
            }
            harness.spin_for(std::time::Duration::from_millis(80));
            harness.wait_for_frame(&view, &delegate)?;
            img = harness.take_screenshot(&view)?;
        }

        // 1. Depth-3 colored <rect> (.percentile.blue: #5b9aff at 0.5 alpha over rgb(30,30,30) -> ~(60, 92, 142))
        let px_rect = img.get_pixel(60, 50).0;
        assert!(
            px_rect[2] > 110 && px_rect[2] > px_rect[0] + 40,
            "depth-3 percentile blue <rect> at (60, 50) should be translucent blue, got {px_rect:?}"
        );

        // 2. Depth-2 <use href="#marker" class="marker orange"> (#ff9900 at 0.8 alpha -> ~(210, 128, 6))
        let px_marker = img.get_pixel(150, 50).0;
        assert!(
            px_marker[0] > 170 && px_marker[1] > 90 && px_marker[2] < 60,
            "depth-2 orange <use href=\"#marker\"> at (150, 50) should be orange, got {px_marker:?}"
        );

        // 3. <defs><linearGradient><stop stop-color="#00cc44"> preserved (not clobbered to black)
        let px_grad = img.get_pixel(260, 50).0;
        assert!(
            px_grad[1] > 170 && px_grad[0] < 40 && px_grad[2] < 100,
            "gradient stop-color <rect> at (260, 50) should be green (#00cc44), got {px_grad:?}"
        );

        // 4. Depth-2 <line class="axis"> (stroke: #aaaaaa)
        let px_axis = img.get_pixel(160, 110).0;
        assert!(
            px_axis[0] > 130 && px_axis[1] > 130 && px_axis[2] > 130,
            "depth-2 axis <line> at (160, 110) should be light grey (#aaa), got {px_axis:?}"
        );

        // 5. Depth-2 <text> rendered with light foreground color below y=130 (dominant-baseline: hanging)
        let mut light_text_pixels = 0usize;
        for y in 130..155 {
            for x in 20..220 {
                let p = img.get_pixel(x, y).0;
                if p[0] > 140 && p[1] > 140 && p[2] > 140 {
                    light_text_pixels += 1;
                }
            }
        }
        assert!(
            light_text_pixels >= 20,
            "depth-2 SVG <text> should render visible light glyphs under y=130..155, found only {light_text_pixels} light pixels"
        );

        // Descendant `display: none` text must NOT render any glyphs.
        let mut hidden_text_pixels = 0usize;
        for y in 168..194 {
            for x in 20..120 {
                let p = img.get_pixel(x, y).0;
                if p[0] > 60 || p[1] > 60 || p[2] > 60 {
                    hidden_text_pixels += 1;
                }
            }
        }
        assert_eq!(
            hidden_text_pixels, 0,
            "descendant SVG <text class=\"hidden-label\"> with display:none should not render"
        );

        // 6. Dynamic revealed SVG initially blue at (60, 230)
        let px_dyn_before = img.get_pixel(60, 230).0;
        assert!(
            px_dyn_before[2] > 110 && px_dyn_before[2] > px_dyn_before[0] + 40,
            "dynamically revealed SVG <rect> at (60, 230) should start blue, got {px_dyn_before:?}"
        );

        // Toggle CSS `fill`/`fill-opacity` directly on depth-2 SVG `<g>` (keeping `color` unchanged
        // to exercise repaint-only SVG restyle diff detection and upward `<svg>` re-serialization).
        harness.eval_json(
            &view,
            r#"
            const g = document.getElementById('dyn-group');
            g.classList.add('fill-magenta');
            return { fill: getComputedStyle(g).fill };
            "#,
        )?;

        for _ in 0..12 {
            harness.spin_for(std::time::Duration::from_millis(80));
            harness.wait_for_frame(&view, &delegate)?;
            img = harness.take_screenshot(&view)?;
            let p = img.get_pixel(60, 230).0;
            if p[0] > 170 && p[2] > 150 && p[1] < 80 {
                break;
            }
        }
        let px_dyn_after = img.get_pixel(60, 230).0;
        assert!(
            px_dyn_after[0] > 170 && px_dyn_after[2] > 150 && px_dyn_after[1] < 80,
            "dynamic class toggle to .fill-magenta (#dd22cc) at (60, 230) should re-serialize SVG, got {px_dyn_after:?}"
        );
        Ok(())
    });

    suite.run("css_table_colspan_rowspan_border_collapse_and_grid_advanced", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #tbl-fixed {
      table-layout: fixed;
      width: 400px;
      border-collapse: collapse;
    }
    #tbl-fixed td {
      border: 2px solid #333;
      padding: 0;
      height: 30px;
      box-sizing: border-box;
    }
    #tbl-sep {
      table-layout: auto;
      border-collapse: separate;
      border-spacing: 10px;
    }
    #tbl-sep td {
      padding: 0;
      height: 20px;
    }
    .w80 { width: 80px; }
    .w160 { width: 160px; }

    #grid-calc {
      display: grid;
      --cols: 5;
      width: 400px;
      grid-template-columns: repeat(calc(var(--cols) - 1), 1fr);
    }
    #grid-calc .wrap { display: contents; }
    #grid-calc .item { height: 25px; }
    #grid-calc .full { grid-column: 1 / -1; height: 20px; }

    #grid-sub-outer {
      display: grid;
      width: 300px;
      grid-template-columns: 100px 200px;
      grid-template-rows: 40px 60px;
    }
    #grid-sub-inner {
      display: grid;
      grid-column: 1 / -1;
      grid-row: 1 / -1;
      grid-template-columns: subgrid;
      grid-template-rows: subgrid;
    }
  </style>
</head>
<body>
  <table id="tbl-fixed">
    <colgroup>
      <col style="width: 100px;">
      <col style="width: 100px;">
      <col style="width: 200px;">
    </colgroup>
    <tr>
      <td id="f-span2" colspan="2">AB</td>
      <td id="f-rspan2" rowspan="2">C12</td>
    </tr>
    <tr>
      <td id="f-a2">A2</td>
      <td id="f-b2">B2</td>
    </tr>
  </table>

  <table id="tbl-sep">
    <tr>
      <td id="s1"><div class="w80"></div></td>
      <td id="s2"><div class="w160"></div></td>
    </tr>
  </table>

  <div id="grid-calc">
    <div class="wrap">
      <div id="gc1" class="item">1</div>
      <div id="gc2" class="item">2</div>
      <div id="gc3" class="item">3</div>
      <div id="gc4" class="item">4</div>
    </div>
    <div id="gc-full" class="full">Full</div>
  </div>

  <div id="grid-sub-outer">
    <div id="grid-sub-inner">
      <div id="sub-a">A</div>
      <div id="sub-b">B</div>
    </div>
  </div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = (id) => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height };
            };
            return {
              tblFixed: rect('tbl-fixed'),
              fSpan2: rect('f-span2'),
              fRspan2: rect('f-rspan2'),
              fA2: rect('f-a2'),
              fB2: rect('f-b2'),
              s1: rect('s1'),
              s2: rect('s2'),
              gc1: rect('gc1'),
              gc2: rect('gc2'),
              gc3: rect('gc3'),
              gc4: rect('gc4'),
              gcFull: rect('gc-full'),
              subgridSupports: CSS.supports('grid-template-columns', 'subgrid'),
              subA: rect('sub-a'),
              subB: rect('sub-b'),
            };
            "#,
        )?;

        // Fixed table layout + colspan="2" (100+100=200px) + rowspan="2" (30+30=60px)
        assert_approx_eq(res["tblFixed"]["w"].as_f64().unwrap(), 400.0, 4.0, "tblFixed.w")?;
        assert_approx_eq(res["fSpan2"]["w"].as_f64().unwrap(), 200.0, 4.0, "colspan=2 width")?;
        assert_approx_eq(res["fA2"]["w"].as_f64().unwrap(), 100.0, 4.0, "fA2 width")?;
        assert_approx_eq(res["fB2"]["w"].as_f64().unwrap(), 100.0, 4.0, "fB2 width")?;
        assert_approx_eq(res["fRspan2"]["w"].as_f64().unwrap(), 200.0, 4.0, "fRspan2 width")?;
        assert_approx_eq(
            res["fRspan2"]["h"].as_f64().unwrap(),
            res["fSpan2"]["h"].as_f64().unwrap() + res["fA2"]["h"].as_f64().unwrap(),
            4.0,
            "rowspan=2 height equals sum of both rows",
        )?;

        // Auto table with separate border-spacing: 10px between s1 and s2
        assert_approx_eq(res["s1"]["w"].as_f64().unwrap(), 80.0, 2.0, "auto table s1.w")?;
        assert_approx_eq(res["s2"]["w"].as_f64().unwrap(), 160.0, 2.0, "auto table s2.w")?;
        let spacing = res["s2"]["x"].as_f64().unwrap()
            - (res["s1"]["x"].as_f64().unwrap() + res["s1"]["w"].as_f64().unwrap());
        assert_approx_eq(spacing, 10.0, 2.0, "border-spacing: 10px")?;

        // CSS Grid repeat(calc(var(--cols) - 1), 1fr) + display: contents + grid-column: 1 / -1
        for (i, key) in ["gc1", "gc2", "gc3", "gc4"].iter().enumerate() {
            assert_approx_eq(
                res[key]["w"].as_f64().unwrap(),
                100.0,
                2.0,
                &format!("repeat(calc(5-1), 1fr) {key}.w"),
            )?;
            assert_approx_eq(
                res[key]["x"].as_f64().unwrap(),
                (i as f64) * 100.0,
                2.0,
                &format!("repeat(calc(5-1), 1fr) {key}.x"),
            )?;
        }
        assert_approx_eq(res["gcFull"]["w"].as_f64().unwrap(), 400.0, 2.0, "gcFull 1/-1 width")?;

        // Subgrid feature detection & behavior report
        let sub_supports = res["subgridSupports"].as_bool().unwrap_or(false);
        eprintln!(
            "  [info] CSS subgrid: CSS.supports={sub_supports}, subA.w={}, subB.w={}",
            res["subA"]["w"], res["subB"]["w"]
        );
        Ok(())
    });

    // -------------------------------------------------------------------------
    // 2. Broad CSS Spec Coverage
    // -------------------------------------------------------------------------

    suite.run("css_flexbox_direction_wrap_grow_shrink_basis_gap_alignment_order", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #wrap-row {
      display: flex;
      flex-direction: row;
      flex-wrap: wrap;
      column-gap: 20px;
      row-gap: 10px;
      width: 240px;
      justify-content: space-between;
      align-items: flex-end;
    }
    .witem { width: 100px; }
    #w1 { height: 30px; order: 2; }
    #w2 { height: 50px; order: 1; }
    #w3 { height: 40px; order: 3; }

    #shrink-row {
      display: flex;
      width: 300px;
    }
    #sh1 { flex: 0 1 200px; height: 20px; }
    #sh2 { flex: 0 3 200px; height: 20px; }

    #col-flex {
      display: flex;
      flex-direction: column;
      height: 150px;
      width: 120px;
      gap: 10px;
      align-items: center;
      justify-content: center;
    }
    #cf1 { width: 60px; height: 30px; }
    #cf2 { width: 80px; height: 40px; align-self: flex-end; }
  </style>
</head>
<body>
  <div id="wrap-row">
    <div id="w1" class="witem">1</div>
    <div id="w2" class="witem">2</div>
    <div id="w3" class="witem">3</div>
  </div>
  <div id="shrink-row">
    <div id="sh1"></div>
    <div id="sh2"></div>
  </div>
  <div id="col-flex">
    <div id="cf1"></div>
    <div id="cf2"></div>
  </div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = (id) => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height, bottom: r.bottom };
            };
            return {
              w1: rect('w1'), w2: rect('w2'), w3: rect('w3'),
              sh1: rect('sh1'), sh2: rect('sh2'),
              col: rect('col-flex'), cf1: rect('cf1'), cf2: rect('cf2'),
            };
            "#,
        )?;

        // order: w2 (order 1) at x=0, w1 (order 2) at x=140 (space-between in 240px with two 100px items)
        assert_approx_eq(res["w2"]["x"].as_f64().unwrap(), 0.0, 1.0, "w2.x (order: 1)")?;
        assert_approx_eq(res["w1"]["x"].as_f64().unwrap(), 140.0, 1.0, "w1.x (order: 2, space-between)")?;
        // align-items: flex-end -> w1 (30px tall) aligns bottom with w2 (50px tall)
        assert_approx_eq(
            res["w1"]["bottom"].as_f64().unwrap(),
            res["w2"]["bottom"].as_f64().unwrap(),
            1.0,
            "w1 bottom matches w2 bottom under align-items: flex-end",
        )?;
        // w3 wraps to line 2: y = 50 (line1 height) + 10 (row-gap) = 60
        assert_approx_eq(res["w3"]["y"].as_f64().unwrap(), 60.0, 1.0, "w3 wrapped y")?;

        // flex-shrink: overflow is 400 - 300 = 100px; scaled shrink factors = 1*200 vs 3*200 (1:3)
        // => sh1 shrinks 25px -> 175px, sh2 shrinks 75px -> 125px
        assert_approx_eq(res["sh1"]["w"].as_f64().unwrap(), 175.0, 1.5, "sh1 flex-shrink")?;
        assert_approx_eq(res["sh2"]["w"].as_f64().unwrap(), 125.0, 1.5, "sh2 flex-shrink")?;

        // column flex: total child height = 30 + 10 + 40 = 80 in 150px -> top offset = (150-80)/2 = 35
        let col_y = res["col"]["y"].as_f64().unwrap();
        assert_approx_eq(res["cf1"]["y"].as_f64().unwrap() - col_y, 35.0, 1.5, "cf1 centered y")?;
        assert_approx_eq(res["cf1"]["x"].as_f64().unwrap(), 30.0, 1.5, "cf1 align-items: center x")?;
        assert_approx_eq(res["cf2"]["y"].as_f64().unwrap() - col_y, 75.0, 1.5, "cf2 y after gap")?;
        assert_approx_eq(res["cf2"]["x"].as_f64().unwrap(), 40.0, 1.5, "cf2 align-self: flex-end x")?;
        Ok(())
    });

    suite.run("css_grid_areas_implicit_tracks_autofit_autofill_alignment_gap", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #areas {
      display: grid;
      width: 320px;
      grid-template-columns: 100px 1fr;
      grid-template-rows: 40px 80px;
      grid-auto-rows: 35px;
      gap: 10px 20px;
      grid-template-areas:
        "head head"
        "nav  main";
      justify-items: center;
      align-items: center;
    }
    #ga-head { grid-area: head; width: 100%; height: 100%; }
    #ga-nav  { grid-area: nav; width: 50px; height: 40px; }
    #ga-main { grid-area: main; width: 100%; height: 100%; }
    #ga-imp  { grid-column: 1 / span 2; width: 100%; height: 100%; }

    #autofit {
      display: grid;
      width: 400px;
      grid-template-columns: repeat(auto-fit, minmax(100px, 1fr));
    }
    #autofill {
      display: grid;
      width: 400px;
      grid-template-columns: repeat(auto-fill, minmax(100px, 1fr));
    }
    .af { height: 20px; }
  </style>
</head>
<body>
  <div id="areas">
    <div id="ga-head">H</div>
    <div id="ga-nav">N</div>
    <div id="ga-main">M</div>
    <div id="ga-imp">Implicit</div>
  </div>
  <div id="autofit">
    <div id="afit1" class="af">1</div>
    <div id="afit2" class="af">2</div>
  </div>
  <div id="autofill">
    <div id="afill1" class="af">1</div>
    <div id="afill2" class="af">2</div>
  </div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = (id) => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height };
            };
            return {
              head: rect('ga-head'),
              nav: rect('ga-nav'),
              main: rect('ga-main'),
              imp: rect('ga-imp'),
              afit1: rect('afit1'),
              afit2: rect('afit2'),
              afill1: rect('afill1'),
              afill2: rect('afill2'),
            };
            "#,
        )?;

        // Areas + gaps: col1=100, col-gap=20, col2=200 => head=320x40
        assert_approx_eq(res["head"]["w"].as_f64().unwrap(), 320.0, 1.0, "head.w")?;
        assert_approx_eq(res["head"]["h"].as_f64().unwrap(), 40.0, 1.0, "head.h")?;
        // nav (50x40) centered inside 100x80 cell at (0, 50) => x=25, y=50+20=70
        assert_approx_eq(res["nav"]["x"].as_f64().unwrap(), 25.0, 1.0, "nav centered x")?;
        assert_approx_eq(res["nav"]["y"].as_f64().unwrap(), 70.0, 1.0, "nav centered y")?;
        // main at (120, 50), 200x80
        assert_approx_eq(res["main"]["x"].as_f64().unwrap(), 120.0, 1.0, "main.x")?;
        assert_approx_eq(res["main"]["w"].as_f64().unwrap(), 200.0, 1.0, "main.w")?;
        // implicit row 3: y = 40 + 10 + 80 + 10 = 140, height = grid-auto-rows 35px
        assert_approx_eq(res["imp"]["y"].as_f64().unwrap(), 140.0, 1.0, "implicit row y")?;
        assert_approx_eq(res["imp"]["h"].as_f64().unwrap(), 35.0, 1.0, "grid-auto-rows height")?;

        // auto-fit collapses empty tracks so 2 items split 400px -> 200px each
        assert_approx_eq(res["afit1"]["w"].as_f64().unwrap(), 200.0, 1.5, "auto-fit item1.w")?;
        assert_approx_eq(res["afit2"]["w"].as_f64().unwrap(), 200.0, 1.5, "auto-fit item2.w")?;
        // auto-fill keeps all 4 tracks of 100px -> 2 items are 100px each
        assert_approx_eq(res["afill1"]["w"].as_f64().unwrap(), 100.0, 1.5, "auto-fill item1.w")?;
        assert_approx_eq(res["afill2"]["w"].as_f64().unwrap(), 100.0, 1.5, "auto-fill item2.w")?;
        Ok(())
    });

    suite.run("css_positioning_sticky_and_z_index_stacking_contexts", || {
        let (view, delegate) = harness.load_html_with_delegate(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; background: white; }
    #stack-stage {
      position: relative;
      width: 200px;
      height: 120px;
    }
    /* Isolated stacking context with z-index: 1 traps its child z-index: 9999 beneath sibling z-index: 2 */
    #ctx-low {
      position: absolute;
      inset: 0;
      z-index: 1;
    }
    #trapped-high {
      position: absolute;
      left: 20px; top: 20px; width: 60px; height: 60px;
      z-index: 9999;
      background: rgb(255, 0, 0);
    }
    #ctx-high {
      position: absolute;
      left: 30px; top: 30px; width: 60px; height: 60px;
      z-index: 2;
      background: rgb(0, 180, 0);
    }
    #fixed-el {
      position: fixed;
      top: 10px;
      left: 300px;
      width: 50px;
      height: 25px;
    }
    #scroller {
      position: relative;
      height: 120px;
      width: 200px;
      overflow-y: auto;
    }
    #sticky-hdr {
      position: sticky;
      top: 0;
      height: 30px;
      background: #222;
    }
    #tall-content {
      height: 600px;
    }
  </style>
</head>
<body>
  <div id="stack-stage">
    <div id="ctx-low"><div id="trapped-high"></div></div>
    <div id="ctx-high"></div>
  </div>
  <div id="fixed-el"></div>
  <div id="scroller">
    <div style="height: 40px;"></div>
    <div id="sticky-hdr">Sticky</div>
    <div id="tall-content"></div>
  </div>
</body>
</html>"#,
        )?;

        harness.wait_for_frame(&view, &delegate)?;
        let img = harness.take_screenshot(&view)?;

        // At (50, 50), #ctx-high (green, z-index: 2) MUST paint over #trapped-high (red, z-index: 9999 inside z-index: 1)!
        let overlap_px = img.get_pixel(50, 50).0;
        assert_eq!(
            overlap_px,
            [0, 180, 0, 255],
            "Expected stacking context isolation (green #ctx-high over red #trapped-high), got {overlap_px:?}"
        );
        // At (25, 25), only #trapped-high (red) is visible
        let red_px = img.get_pixel(25, 25).0;
        assert_eq!(
            red_px,
            [255, 0, 0, 255],
            "Expected red #trapped-high at (25, 25), got {red_px:?}"
        );

        let res = harness.eval_json(
            &view,
            r#"
            const scroller = document.getElementById('scroller');
            const sticky = document.getElementById('sticky-hdr');
            const scrollerTop = scroller.getBoundingClientRect().top;
            const stickyBefore = sticky.getBoundingClientRect().top;
            scroller.scrollTop = 150;
            const stickyAfter = sticky.getBoundingClientRect().top;
            const hitTop = document.elementFromPoint(50, 50)?.id || null;
            const fix = document.getElementById('fixed-el').getBoundingClientRect();
            return {
              hitTop,
              fixX: fix.x,
              fixY: fix.y,
              scrollerTop,
              stickyBefore,
              stickyAfter,
              scrollTop: scroller.scrollTop,
            };
            "#,
        )?;

        assert_eq!(res["hitTop"], "ctx-high");
        assert_approx_eq(res["fixX"].as_f64().unwrap(), 300.0, 1.0, "fixed.x")?;
        assert_approx_eq(res["fixY"].as_f64().unwrap(), 10.0, 1.0, "fixed.y")?;
        // Before scroll, sticky is 40px below scroller top; after scrolling 150px, sticky pins to scrollerTop
        assert_approx_eq(
            res["stickyBefore"].as_f64().unwrap() - res["scrollerTop"].as_f64().unwrap(),
            40.0,
            2.0,
            "sticky initial offset",
        )?;
        assert_approx_eq(
            res["stickyAfter"].as_f64().unwrap(),
            res["scrollerTop"].as_f64().unwrap(),
            2.0,
            "sticky pinned to scroller top after scroll",
        )?;
        Ok(())
    });

    suite.run("css_box_model_aspect_ratio_min_max_and_margin_collapse", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #bb { box-sizing: border-box; width: 120px; height: 80px; padding: 10px; border: 5px solid #000; }
    #cb { box-sizing: content-box; width: 120px; height: 80px; padding: 10px; border: 5px solid #000; }
    #ar-w { width: 160px; aspect-ratio: 16 / 9; }
    #ar-flex { display: flex; }
    #ar-h { height: 90px; width: auto; aspect-ratio: 16 / 9; }
    #ar-h-ib { height: 90px; width: auto; aspect-ratio: 16 / 9; display: inline-block; }
    #minmax-precedence { width: 100px; max-width: 80px; min-width: 140px; height: 50px; max-height: 30px; min-height: 60px; }
    #m1 { height: 20px; margin-bottom: 30px; }
    #m2 { height: 20px; margin-top: 20px; }
    #bfc-flex { display: flex; flex-direction: column; }
    #fm1 { height: 20px; margin-bottom: 30px; }
    #fm2 { height: 20px; margin-top: 20px; }
  </style>
</head>
<body>
  <div id="bb"></div>
  <div id="cb"></div>
  <div id="ar-w"></div>
  <div id="ar-flex"><div id="ar-h"></div></div>
  <div id="ar-h-ib"></div>
  <div id="minmax-precedence"></div>
  <div id="m1"></div>
  <div id="m2"></div>
  <div id="bfc-flex">
    <div id="fm1"></div>
    <div id="fm2"></div>
  </div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = (id) => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height, bottom: r.bottom };
            };
            return {
              bb: rect('bb'),
              cb: rect('cb'),
              arW: rect('ar-w'),
              arH: rect('ar-h'),
              arHIb: rect('ar-h-ib'),
              mm: rect('minmax-precedence'),
              m1: rect('m1'),
              m2: rect('m2'),
              fm1: rect('fm1'),
              fm2: rect('fm2'),
            };
            "#,
        )?;

        // box-sizing
        assert_approx_eq(res["bb"]["w"].as_f64().unwrap(), 120.0, 1.0, "border-box w")?;
        assert_approx_eq(res["bb"]["h"].as_f64().unwrap(), 80.0, 1.0, "border-box h")?;
        assert_approx_eq(res["cb"]["w"].as_f64().unwrap(), 150.0, 1.0, "content-box w")?;
        assert_approx_eq(res["cb"]["h"].as_f64().unwrap(), 110.0, 1.0, "content-box h")?;

        // aspect-ratio 16/9 (definite width -> auto height, and definite height flex item -> auto width)
        assert_approx_eq(res["arW"]["w"].as_f64().unwrap(), 160.0, 1.0, "ar-w width")?;
        assert_approx_eq(res["arW"]["h"].as_f64().unwrap(), 90.0, 1.0, "ar-w height")?;
        assert_approx_eq(res["arH"]["h"].as_f64().unwrap(), 90.0, 1.0, "ar-h height")?;
        assert_approx_eq(res["arH"]["w"].as_f64().unwrap(), 160.0, 1.0, "ar-h width (flex item)")?;
        eprintln!(
            "  [info] aspect-ratio inline-block height->auto-width: w={}, h={}",
            res["arHIb"]["w"], res["arHIb"]["h"]
        );

        // min-width > max-width -> min-width wins per CSS Sizing 3
        assert_approx_eq(res["mm"]["w"].as_f64().unwrap(), 140.0, 1.0, "min-width beats max-width")?;
        assert_approx_eq(res["mm"]["h"].as_f64().unwrap(), 60.0, 1.0, "min-height beats max-height")?;

        // Block vertical margin collapsing: max(30, 20) = 30px
        let block_gap = res["m2"]["y"].as_f64().unwrap() - res["m1"]["bottom"].as_f64().unwrap();
        assert_approx_eq(block_gap, 30.0, 1.0, "adjacent block vertical margin collapse")?;

        // Flex items do NOT collapse margins: 30 + 20 = 50px
        let flex_gap = res["fm2"]["y"].as_f64().unwrap() - res["fm1"]["bottom"].as_f64().unwrap();
        assert_approx_eq(flex_gap, 50.0, 1.0, "flex items do not collapse margins")?;
        Ok(())
    });

    suite.run("css_selectors_level4_is_where_not_has_nth_child_of_attrs_combinators", || {
        let view = harness.load_html(
            r##"<!DOCTYPE html>
<html>
<head>
  <style>
    :is(.alpha, .beta) > .leaf { color: rgb(11, 22, 33); }
    :where(#zero-spec-el) { color: rgb(1, 1, 1); }
    div.low { color: rgb(44, 55, 66); }
    .tag:not(.muted, .disabled) { color: rgb(77, 88, 99); }
    .card:has(> .badge) { background-color: rgb(240, 250, 240); }
    .list > li:nth-child(2n+1) { font-size: 18px; }
    .list > li:nth-last-child(2) { letter-spacing: 2px; }
    .list > li:nth-child(2n+1 of .keep) { color: rgb(200, 30, 30); }
    a[data-k^="pre"][data-k$="suf"][data-k*="mid"] { color: rgb(10, 100, 200); }
    a[data-words~="beta"] { font-weight: 700; }
    a[data-lang|="en"] { font-style: italic; }
    .lead + .adj { color: rgb(123, 45, 67); }
    .lead ~ .sib { background-color: rgb(230, 230, 245); }
  </style>
</head>
<body>
  <div class="beta"><span id="leaf" class="leaf">L</span></div>
  <div id="zero-spec-el" class="low">Z</div>
  <span id="t1" class="tag">1</span>
  <span id="t2" class="tag muted">2</span>
  <span id="t3" class="tag disabled">3</span>

  <div id="card-with" class="card"><span class="badge">New</span></div>
  <div id="card-without" class="card"><span>Plain</span></div>

  <ul class="list">
    <li id="n1" class="drop">drop</li>
    <li id="n2" class="keep">keep #1 (odd -> red)</li>
    <li id="n3" class="keep">keep #2 (even)</li>
    <li id="n4" class="drop">drop</li>
    <li id="n5" class="keep">keep #3 (odd -> red)</li>
  </ul>

  <a id="attr-el" data-k="pre-mid-suf" data-words="alpha beta gamma" data-lang="en-US" href="#">A</a>
  <div>
    <p class="lead">Lead</p>
    <p id="adj" class="adj sib">Adj</p>
    <p id="sib" class="sib">Sib</p>
  </div>
</body>
</html>"##,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const cs = (id) => getComputedStyle(document.getElementById(id));
            return {
              leaf: cs('leaf').color,
              zeroSpec: cs('zero-spec-el').color,
              t1: cs('t1').color,
              t2: cs('t2').color,
              t3: cs('t3').color,
              hasSupported: CSS.supports('selector(:has(*))'),
              cardWithBg: cs('card-with').backgroundColor,
              cardWithoutBg: cs('card-without').backgroundColor,
              nthOfSupported: CSS.supports('selector(:nth-child(2n+1 of .keep))'),
              n1FontSize: cs('n1').fontSize,
              n2FontSize: cs('n2').fontSize,
              n4LetterSpacing: cs('n4').letterSpacing,
              n1: cs('n1').color,
              n2: cs('n2').color,
              n3: cs('n3').color,
              n5: cs('n5').color,
              attrColor: cs('attr-el').color,
              attrWeight: cs('attr-el').fontWeight,
              attrStyle: cs('attr-el').fontStyle,
              adjColor: cs('adj').color,
              adjBg: cs('adj').backgroundColor,
              sibBg: cs('sib').backgroundColor,
            };
            "#,
        )?;

        assert_eq!(res["leaf"], "rgb(11, 22, 33)");
        assert_eq!(res["zeroSpec"], "rgb(44, 55, 66)");
        assert_eq!(res["t1"], "rgb(77, 88, 99)");
        assert_ne!(res["t2"], "rgb(77, 88, 99)");
        assert_ne!(res["t3"], "rgb(77, 88, 99)");
        assert_eq!(res["n1FontSize"], "18px");
        assert_ne!(res["n2FontSize"], "18px");
        assert_eq!(res["n4LetterSpacing"], "2px");
        assert_eq!(res["attrColor"], "rgb(10, 100, 200)");
        assert_eq!(res["attrWeight"], "700");
        assert_eq!(res["attrStyle"], "italic");
        assert_eq!(res["adjColor"], "rgb(123, 45, 67)");
        assert_eq!(res["adjBg"], "rgb(230, 230, 245)");
        assert_eq!(res["sibBg"], "rgb(230, 230, 245)");

        // :has() — feature-detect (upstream Servo does not yet enable :has() in Stylo)
        if res["hasSupported"] == true {
            assert_eq!(res["cardWithBg"], "rgb(240, 250, 240)");
            assert_ne!(res["cardWithoutBg"], "rgb(240, 250, 240)");
        } else {
            eprintln!("  [info] CSS :has() selector not yet enabled in Servo (CSS.supports=false)");
        }

        // :nth-child(An+B of S) — strictly verified (enabled via layout.css.nth-child-of.enabled)
        assert_eq!(
            res["nthOfSupported"], true,
            "Expected :nth-child(An+B of S) support"
        );
        assert_ne!(res["n1"], "rgb(200, 30, 30)");
        assert_eq!(res["n2"], "rgb(200, 30, 30)");
        assert_ne!(res["n3"], "rgb(200, 30, 30)");
        assert_eq!(res["n5"], "rgb(200, 30, 30)");
        Ok(())
    });

    suite.run("css_cascade_layers_vars_math_colors_media_supports", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    @layer base, theme, utilities;

    @layer base {
      #layered.box.strong { color: rgb(255, 0, 0); background-color: rgb(10, 10, 10) !important; }
    }
    @layer utilities {
      .box { color: rgb(0, 150, 0); background-color: rgb(20, 20, 20) !important; }
    }

    :root {
      --base-w: 100px;
      --gap: 25px;
    }
    #math-box {
      width: calc(var(--base-w) * 2 + var(--gap));
      height: clamp(40px, 80px, 60px);
      min-width: min(180px, 250px);
      max-height: max(50px, 75px);
      color: var(--unset-a, var(--unset-b, rgb(33, 66, 99)));
    }
    #color-box {
      color: rgb(10 20 30 / 0.5);
      background-color: color-mix(in srgb, rgb(255, 0, 0) 50%, rgb(0, 0, 255));
    }
    #supports-box { opacity: 0.25; }
    @supports (display: grid) and (not (display: nonexistent-layout)) {
      #supports-box { opacity: 0.75; }
    }
    #media-box { padding-left: 5px; }
    @media (min-width: 400px) and (max-width: 2000px) {
      #media-box { padding-left: 35px; }
    }
  </style>
</head>
<body>
  <div id="layered" class="box strong">Layer</div>
  <div id="math-box">Math</div>
  <div id="color-box">Color</div>
  <div id="supports-box">Supports</div>
  <div id="media-box">Media</div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const cs = (id) => getComputedStyle(document.getElementById(id));
            return {
              layerColor: cs('layered').color,
              layerImpBg: cs('layered').backgroundColor,
              mathW: cs('math-box').width,
              mathH: cs('math-box').height,
              mathMinW: cs('math-box').minWidth,
              mathMaxH: cs('math-box').maxHeight,
              mathColor: cs('math-box').color,
              rgbModern: cs('color-box').color,
              colorMixSupported: CSS.supports('color', 'color-mix(in srgb, red 50%, blue)'),
              colorMixBg: cs('color-box').backgroundColor,
              supportsOpacity: cs('supports-box').opacity,
              mediaPad: cs('media-box').paddingLeft,
            };
            "#,
        )?;

        // @layer: later layer `utilities` beats higher-specificity `base` for normal declarations,
        // while `!important` reverses layer priority so `base` wins!
        assert_eq!(res["layerColor"], "rgb(0, 150, 0)");
        assert_eq!(res["layerImpBg"], "rgb(10, 10, 10)");

        // CSS Math + nested var() fallback
        assert_eq!(res["mathW"], "225px");
        assert_eq!(res["mathH"], "60px");
        assert_eq!(res["mathMinW"], "180px");
        assert_eq!(res["mathMaxH"], "75px");
        assert_eq!(res["mathColor"], "rgb(33, 66, 99)");

        // Modern rgb(r g b / a) syntax
        assert_eq!(res["rgbModern"], "rgba(10, 20, 30, 0.5)");

        // color-mix()
        assert_eq!(res["colorMixSupported"], true, "Expected color-mix() support");
        let mix_bg = res["colorMixBg"].as_str().unwrap_or("");
        assert!(
            mix_bg.contains("128") || mix_bg.contains("127") || mix_bg.contains("0.5"),
            "Expected 50/50 red+blue color-mix computed color, got {mix_bg}"
        );

        // @supports & @media
        assert_eq!(res["supportsOpacity"], "0.75");
        assert_eq!(res["mediaPad"], "35px");
        Ok(())
    });

    suite.run("css_transforms_opacity_border_radius_overflow_filter_clip_path", || {
        let (view, delegate) = harness.load_html_with_delegate(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; background: rgb(255, 255, 255); }
    #rot-box {
      position: absolute;
      left: 20px;
      top: 20px;
      width: 100px;
      height: 40px;
      transform-origin: center center;
      transform: rotate(90deg);
    }
    #alpha-box {
      position: absolute;
      left: 200px;
      top: 20px;
      width: 60px;
      height: 60px;
      background: rgb(0, 0, 255);
      opacity: 0.5;
    }
    #radius-box {
      position: absolute;
      left: 300px;
      top: 20px;
      width: 80px;
      height: 80px;
      border-radius: 40px;
      background: rgb(255, 0, 0);
    }
    #ov-hidden {
      position: absolute;
      left: 20px;
      top: 160px;
      width: 100px;
      height: 50px;
      overflow: hidden;
    }
    #ov-auto {
      position: absolute;
      left: 160px;
      top: 160px;
      width: 100px;
      height: 50px;
      overflow: auto;
    }
    .tall-child { width: 250px; height: 200px; }
    #filter-box {
      position: absolute;
      left: 420px;
      top: 20px;
      width: 60px;
      height: 60px;
      background: rgb(0, 0, 0);
      filter: invert(1);
    }
    #clip-box {
      position: absolute;
      left: 520px;
      top: 20px;
      width: 80px;
      height: 80px;
      background: rgb(0, 128, 0);
      clip-path: inset(20px 20px 20px 20px);
    }
  </style>
</head>
<body>
  <div id="rot-box"></div>
  <div id="alpha-box"></div>
  <div id="radius-box"></div>
  <div id="ov-hidden"><div class="tall-child"></div></div>
  <div id="ov-auto"><div class="tall-child"></div></div>
  <div id="filter-box"></div>
  <div id="clip-box"></div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rot = document.getElementById('rot-box').getBoundingClientRect();
            const ovH = document.getElementById('ov-hidden');
            const ovA = document.getElementById('ov-auto');
            ovA.scrollTop = 40;
            return {
              rotW: rot.width,
              rotH: rot.height,
              ovHClientH: ovH.clientHeight,
              ovHScrollH: ovH.scrollHeight,
              ovAScrollTop: ovA.scrollTop,
              ovAScrollW: ovA.scrollWidth,
              opacityCs: getComputedStyle(document.getElementById('alpha-box')).opacity,
              radiusCs: getComputedStyle(document.getElementById('radius-box')).borderTopLeftRadius,
              filterSupports: CSS.supports('filter', 'invert(1)'),
              filterCs: getComputedStyle(document.getElementById('filter-box')).filter,
              clipSupports: CSS.supports('clip-path', 'inset(20px)'),
              clipCs: getComputedStyle(document.getElementById('clip-box')).clipPath,
            };
            "#,
        )?;

        // 100x40 rotated 90deg -> bounding box swaps to 40x100!
        assert_approx_eq(res["rotW"].as_f64().unwrap(), 40.0, 1.5, "rotated 90deg width")?;
        assert_approx_eq(res["rotH"].as_f64().unwrap(), 100.0, 1.5, "rotated 90deg height")?;

        // Overflow geometry & scrolling
        assert_eq!(res["ovHClientH"], 50);
        assert_eq!(res["ovHScrollH"], 200);
        assert_eq!(res["ovAScrollTop"], 40);
        assert_eq!(res["ovAScrollW"], 250);

        // Computed opacity & border-radius
        assert_eq!(res["opacityCs"], "0.5");
        assert_eq!(res["radiusCs"], "40px");

        // Screenshot verification of opacity blending, border-radius corner clipping, filter & clip-path
        harness.wait_for_frame(&view, &delegate)?;
        let img = harness.take_screenshot(&view)?;

        // #alpha-box (blue at opacity 0.5 over white) -> ~(128, 128, 255)
        let alpha_px = img.get_pixel(230, 50).0;
        assert!(
            (alpha_px[0] as i32 - 128).abs() <= 6
                && (alpha_px[1] as i32 - 128).abs() <= 6
                && alpha_px[2] >= 250,
            "Expected ~50% blended blue over white for opacity: 0.5, got {alpha_px:?}"
        );

        // #radius-box (80x80 circle at 300..380, 20..100): corner (301, 21) is clipped white, center (340, 60) is red
        assert_eq!(
            img.get_pixel(301, 21).0,
            [255, 255, 255, 255],
            "border-radius corner (301, 21) should be clipped to white"
        );
        assert_eq!(
            img.get_pixel(340, 60).0,
            [255, 0, 0, 255],
            "border-radius center (340, 60) should be solid red"
        );

        // Filter & clip-path: verify computed values and report pixel rendering status
        assert_eq!(res["filterSupports"], true);
        let filter_px = img.get_pixel(450, 50).0;
        let clip_corner_px = img.get_pixel(525, 25).0;
        let clip_center_px = img.get_pixel(560, 60).0;
        eprintln!(
            "  [info] filter(invert(1)): cs={}, px={filter_px:?}; clip-path(inset(20px)): supports={}, cs={}, corner={clip_corner_px:?}, center={clip_center_px:?}",
            res["filterCs"], res["clipSupports"], res["clipCs"]
        );
        assert_eq!(
            filter_px,
            [255, 255, 255, 255],
            "filter: invert(1) on black box should render white, got {filter_px:?}"
        );
        assert_eq!(
            clip_corner_px,
            [255, 255, 255, 255],
            "clip-path: inset(20px) outer corner should be clipped white, got {clip_corner_px:?}"
        );
        assert_eq!(
            clip_center_px,
            [0, 128, 0, 255],
            "clip-path: inset(20px) center should remain green, got {clip_center_px:?}"
        );

        Ok(())
    });

    suite.finish();
}
