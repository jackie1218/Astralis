//! Web-Spec Conformance Suite 2: CSS Selectors, Cascade, Custom Properties,
//! Flexbox, Grid, Positioning, Transforms, Media Queries & Adopted Stylesheets.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, assert_approx_eq};

#[test]
fn spec_css_layout_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("spec_css_layout");

    suite.run("css_selectors_level4_is_where_not_nth_child_and_attrs", || {
        let view = harness.load_html(
            r##"<!DOCTYPE html>
<html>
<head>
  <style>
    :is(.card, .panel) > span { color: rgb(10, 20, 30); }
    :where(#zero-spec) { color: rgb(1, 2, 3); }
    p { color: rgb(40, 50, 60); }
    li:nth-child(2n+1):not(.skip) { color: rgb(200, 10, 10); }
    a[data-role^="ext"][data-role$="link"] { color: rgb(0, 120, 240); }
  </style>
</head>
<body>
  <div class="panel"><span id="s1">Inside Panel</span></div>
  <p id="zero-spec">Zero Specificity</p>
  <ul>
    <li id="li1">1</li>
    <li id="li2">2</li>
    <li id="li3" class="skip">3</li>
    <li id="li4">4</li>
    <li id="li5">5</li>
  </ul>
  <a id="lnk" data-role="external-link" href="#">Link</a>
</body>
</html>"##,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            return {
              s1: getComputedStyle(document.getElementById('s1')).color,
              // :where(#zero-spec) has 0 specificity, so `p` (0,0,1) wins!
              zeroSpec: getComputedStyle(document.getElementById('zero-spec')).color,
              li1: getComputedStyle(document.getElementById('li1')).color,
              li2: getComputedStyle(document.getElementById('li2')).color,
              li3: getComputedStyle(document.getElementById('li3')).color,
              li5: getComputedStyle(document.getElementById('li5')).color,
              lnk: getComputedStyle(document.getElementById('lnk')).color,
              matchesTest: document.getElementById('s1').matches(':is(.card, .panel) > span'),
              queryCount: document.querySelectorAll('li:nth-child(odd):not(.skip)').length,
            };
            "#,
        )?;

        assert_eq!(res["s1"], "rgb(10, 20, 30)");
        assert_eq!(res["zeroSpec"], "rgb(40, 50, 60)");
        assert_eq!(res["li1"], "rgb(200, 10, 10)");
        assert_ne!(res["li2"], "rgb(200, 10, 10)");
        assert_ne!(res["li3"], "rgb(200, 10, 10)");
        assert_eq!(res["li5"], "rgb(200, 10, 10)");
        assert_eq!(res["lnk"], "rgb(0, 120, 240)");
        assert_eq!(res["matchesTest"], true);
        assert_eq!(res["queryCount"], 2);
        Ok(())
    });

    suite.run("css_cascade_specificity_and_important", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    #box.highlight { color: rgb(255, 0, 0); background-color: rgb(10, 10, 10); }
    .highlight { color: rgb(0, 255, 0) !important; background-color: rgb(20, 20, 20); }
    div { color: rgb(0, 0, 255); }
    .order-test { border-top-width: 4px; }
    .order-test { border-top-width: 9px; border-top-style: solid; }
  </style>
</head>
<body>
  <div id="box" class="highlight order-test" style="background-color: rgb(30, 30, 30);">Cascade</div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const cs = getComputedStyle(document.getElementById('box'));
            return {
              color: cs.color,
              bg: cs.backgroundColor,
              borderTop: cs.borderTopWidth,
            };
            "#,
        )?;

        // !important on class beats ID selector
        assert_eq!(res["color"], "rgb(0, 255, 0)");
        // Inline style beats ID + class selector
        assert_eq!(res["bg"], "rgb(30, 30, 30)");
        // Later source-order rule of equal specificity wins
        assert_eq!(res["borderTop"], "9px");
        Ok(())
    });

    suite.run("css_custom_properties_inheritance_fallback_and_js", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    :root { --primary: rgb(11, 22, 33); --unit: 48px; }
    #parent { --inherited: rgb(44, 55, 66); }
    #child {
      color: var(--inherited);
      background-color: var(--missing, rgb(77, 88, 99));
      width: var(--unit);
    }
  </style>
</head>
<body>
  <div id="parent"><div id="child">Custom Props</div></div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const child = document.getElementById('child');
            const before = {
              color: getComputedStyle(child).color,
              bg: getComputedStyle(child).backgroundColor,
              width: getComputedStyle(child).width,
            };
            document.documentElement.style.setProperty('--unit', '128px');
            document.getElementById('parent').style.setProperty('--inherited', 'rgb(99, 111, 222)');
            const after = {
              color: getComputedStyle(child).color,
              width: getComputedStyle(child).width,
              rawVar: getComputedStyle(child).getPropertyValue('--unit').trim(),
            };
            return { before, after };
            "#,
        )?;

        assert_eq!(res["before"]["color"], "rgb(44, 55, 66)");
        assert_eq!(res["before"]["bg"], "rgb(77, 88, 99)");
        assert_eq!(res["before"]["width"], "48px");
        assert_eq!(res["after"]["color"], "rgb(99, 111, 222)");
        assert_eq!(res["after"]["width"], "128px");
        assert_eq!(res["after"]["rawVar"], "128px");
        Ok(())
    });

    suite.run("css_flexbox_layout_bounding_rects_and_flex_grow", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #flex {
      display: flex;
      flex-direction: row;
      width: 600px;
      height: 100px;
      align-items: center;
    }
    #f1 { flex: 1 0 0px; height: 40px; }
    #f2 { flex: 2 0 0px; height: 60px; }
    #f3 { flex: 3 0 0px; height: 80px; }
  </style>
</head>
<body>
  <div id="flex">
    <div id="f1"></div>
    <div id="f2"></div>
    <div id="f3"></div>
  </div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = id => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height };
            };
            return { f1: rect('f1'), f2: rect('f2'), f3: rect('f3') };
            "#,
        )?;

        // Total flex-grow = 1 + 2 + 3 = 6 over 600px => 100px, 200px, 300px
        assert_approx_eq(res["f1"]["x"].as_f64().unwrap(), 0.0, 1.0, "f1.x")?;
        assert_approx_eq(res["f1"]["w"].as_f64().unwrap(), 100.0, 1.0, "f1.w")?;
        assert_approx_eq(res["f1"]["y"].as_f64().unwrap(), 30.0, 1.0, "f1.y (align-items: center)")?;

        assert_approx_eq(res["f2"]["x"].as_f64().unwrap(), 100.0, 1.0, "f2.x")?;
        assert_approx_eq(res["f2"]["w"].as_f64().unwrap(), 200.0, 1.0, "f2.w")?;
        assert_approx_eq(res["f2"]["y"].as_f64().unwrap(), 20.0, 1.0, "f2.y (align-items: center)")?;

        assert_approx_eq(res["f3"]["x"].as_f64().unwrap(), 300.0, 1.0, "f3.x")?;
        assert_approx_eq(res["f3"]["w"].as_f64().unwrap(), 300.0, 1.0, "f3.w")?;
        assert_approx_eq(res["f3"]["y"].as_f64().unwrap(), 10.0, 1.0, "f3.y (align-items: center)")?;
        Ok(())
    });

    suite.run("css_grid_2d_track_coordinates", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #grid {
      display: grid;
      grid-template-columns: 100px 1fr 2fr;
      grid-template-rows: 50px 80px;
      column-gap: 10px;
      row-gap: 20px;
      width: 420px;
    }
    #g1 { grid-column: 1; grid-row: 1; }
    #g2 { grid-column: 2; grid-row: 1; }
    #g3 { grid-column: 3; grid-row: 1; }
    #g4 { grid-column: 2 / span 2; grid-row: 2; }
  </style>
</head>
<body>
  <div id="grid">
    <div id="g1"></div>
    <div id="g2"></div>
    <div id="g3"></div>
    <div id="g4"></div>
  </div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = id => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height };
            };
            return { g1: rect('g1'), g2: rect('g2'), g3: rect('g3'), g4: rect('g4') };
            "#,
        )?;

        // Remaining width for fr tracks: 420 - 100 - 2*10 = 300px => 1fr = 100px, 2fr = 200px
        assert_approx_eq(res["g1"]["x"].as_f64().unwrap(), 0.0, 1.0, "g1.x")?;
        assert_approx_eq(res["g1"]["y"].as_f64().unwrap(), 0.0, 1.0, "g1.y")?;
        assert_approx_eq(res["g1"]["w"].as_f64().unwrap(), 100.0, 1.0, "g1.w")?;
        assert_approx_eq(res["g1"]["h"].as_f64().unwrap(), 50.0, 1.0, "g1.h")?;

        assert_approx_eq(res["g2"]["x"].as_f64().unwrap(), 110.0, 1.0, "g2.x")?;
        assert_approx_eq(res["g2"]["w"].as_f64().unwrap(), 100.0, 1.0, "g2.w")?;

        assert_approx_eq(res["g3"]["x"].as_f64().unwrap(), 220.0, 1.0, "g3.x")?;
        assert_approx_eq(res["g3"]["w"].as_f64().unwrap(), 200.0, 1.0, "g3.w")?;

        // g4 spans columns 2 & 3 (100 + 10 + 200 = 310px) at row 2 (y = 50 + 20 = 70px, h = 80px)
        assert_approx_eq(res["g4"]["x"].as_f64().unwrap(), 110.0, 1.0, "g4.x")?;
        assert_approx_eq(res["g4"]["y"].as_f64().unwrap(), 70.0, 1.0, "g4.y")?;
        assert_approx_eq(res["g4"]["w"].as_f64().unwrap(), 310.0, 1.0, "g4.w")?;
        assert_approx_eq(res["g4"]["h"].as_f64().unwrap(), 80.0, 1.0, "g4.h")?;
        Ok(())
    });

    suite.run("css_positioning_relative_absolute_fixed_and_box_sizing", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #rel {
      position: relative;
      top: 25px;
      left: 30px;
      width: 200px;
      height: 150px;
      padding: 15px;
      border: 5px solid black;
      box-sizing: border-box;
    }
    #abs {
      position: absolute;
      top: 10px;
      left: 20px;
      width: 50px;
      height: 40px;
    }
    #fix {
      position: fixed;
      top: 12px;
      left: 400px;
      width: 60px;
      height: 30px;
    }
    #content-box {
      width: 100px;
      height: 50px;
      padding: 10px;
      border: 5px solid black;
      box-sizing: content-box;
    }
  </style>
</head>
<body>
  <div id="rel"><div id="abs"></div></div>
  <div id="fix"></div>
  <div id="content-box"></div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const rect = id => {
              const r = document.getElementById(id).getBoundingClientRect();
              return { x: r.x, y: r.y, w: r.width, h: r.height };
            };
            return {
              rel: rect('rel'),
              abs: rect('abs'),
              fix: rect('fix'),
              cb: rect('content-box'),
            };
            "#,
        )?;

        // border-box includes padding + border within declared 200x150
        assert_approx_eq(res["rel"]["x"].as_f64().unwrap(), 30.0, 1.0, "rel.x")?;
        assert_approx_eq(res["rel"]["y"].as_f64().unwrap(), 25.0, 1.0, "rel.y")?;
        assert_approx_eq(res["rel"]["w"].as_f64().unwrap(), 200.0, 1.0, "rel.w")?;
        assert_approx_eq(res["rel"]["h"].as_f64().unwrap(), 150.0, 1.0, "rel.h")?;

        // absolute child positioned relative to #rel padding edge: (30 + 5 border + 20, 25 + 5 border + 10)
        assert_approx_eq(res["abs"]["x"].as_f64().unwrap(), 55.0, 1.0, "abs.x")?;
        assert_approx_eq(res["abs"]["y"].as_f64().unwrap(), 40.0, 1.0, "abs.y")?;

        // fixed positioned relative to viewport
        assert_approx_eq(res["fix"]["x"].as_f64().unwrap(), 400.0, 1.0, "fix.x")?;
        assert_approx_eq(res["fix"]["y"].as_f64().unwrap(), 12.0, 1.0, "fix.y")?;

        // content-box adds 2*(10+5)=30px to width & height
        assert_approx_eq(res["cb"]["w"].as_f64().unwrap(), 130.0, 1.0, "cb.w")?;
        assert_approx_eq(res["cb"]["h"].as_f64().unwrap(), 80.0, 1.0, "cb.h")?;
        Ok(())
    });

    suite.run("css_transforms_translate_and_scale_geometry", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    html, body { margin: 0; padding: 0; }
    #tbox {
      width: 100px;
      height: 50px;
      transform-origin: 0 0;
      transform: translate(40px, 30px) scale(2, 3);
    }
  </style>
</head>
<body>
  <div id="tbox"></div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const r = document.getElementById('tbox').getBoundingClientRect();
            return { x: r.x, y: r.y, w: r.width, h: r.height };
            "#,
        )?;

        assert_approx_eq(res["x"].as_f64().unwrap(), 40.0, 1.0, "tbox.x")?;
        assert_approx_eq(res["y"].as_f64().unwrap(), 30.0, 1.0, "tbox.y")?;
        assert_approx_eq(res["w"].as_f64().unwrap(), 200.0, 1.0, "tbox.w")?;
        assert_approx_eq(res["h"].as_f64().unwrap(), 150.0, 1.0, "tbox.h")?;
        Ok(())
    });

    suite.run("css_media_queries_and_computed_style", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<head>
  <style>
    #mq { font-size: 14px; }
    @media (min-width: 100px) {
      #mq { font-size: 24px; color: rgb(15, 160, 85); }
    }
    @media (min-width: 99999px) {
      #mq { font-size: 99px; }
    }
  </style>
</head>
<body>
  <div id="mq">Responsive</div>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const el = document.getElementById('mq');
            const cs = getComputedStyle(el);
            return {
              min100: window.matchMedia('(min-width: 100px)').matches,
              min99999: window.matchMedia('(min-width: 99999px)').matches,
              screen: window.matchMedia('screen').matches,
              fontSize: cs.fontSize,
              color: cs.color,
            };
            "#,
        )?;

        assert_eq!(res["min100"], true);
        assert_eq!(res["min99999"], false);
        assert_eq!(res["screen"], true);
        assert_eq!(res["fontSize"], "24px");
        assert_eq!(res["color"], "rgb(15, 160, 85)");
        Ok(())
    });

    suite.run("css_constructable_and_adopted_stylesheets", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<body>
  <div id="target" class="adopted-box">Adopted Stylesheet Target</div>
</body>
</html>"#,
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const sheet = new CSSStyleSheet();
            sheet.replaceSync('.adopted-box { width: 173px; color: rgb(12, 34, 56); }');
            document.adoptedStyleSheets = [sheet];
            const el = document.getElementById('target');
            const syncStyle = {
              width: getComputedStyle(el).width,
              color: getComputedStyle(el).color,
              count: document.adoptedStyleSheets.length,
            };
            await sheet.replace('.adopted-box { width: 245px; color: rgb(65, 43, 21); }');
            const asyncStyle = {
              width: getComputedStyle(el).width,
              color: getComputedStyle(el).color,
            };
            return { syncStyle, asyncStyle };
            "#,
        )?;

        assert_eq!(res["syncStyle"]["count"], 1);
        assert_eq!(res["syncStyle"]["width"], "173px");
        assert_eq!(res["syncStyle"]["color"], "rgb(12, 34, 56)");
        assert_eq!(res["asyncStyle"]["width"], "245px");
        assert_eq!(res["asyncStyle"]["color"], "rgb(65, 43, 21)");
        Ok(())
    });

    suite.finish();
}
