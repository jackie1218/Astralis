//! HTML5 & Web Platform APIs Compliance Test Suite.
//!
//! Covers:
//! - Semantic HTML5 landmarks (`<header>`, `<nav>`, `<main>`, `<article>`, `<section>`, `<aside>`,
//!   `<footer>`), interactive `<details>`/`<summary>`, and `<dialog>` (`show`/`showModal`/`close`/`returnValue`)
//! - Forms & Constraint Validation API (`required`, `minlength`, `maxlength`, `pattern`,
//!   `type="email"`, `type="number"`, `min`/`max`/`step`, `checkValidity()`, `validity`, `setCustomValidity()`)
//! - `<canvas>` 2D API (`fillRect`, paths/`arc`, linear & radial gradients, transforms, `save`/`restore`,
//!   `globalAlpha`, `getImageData` RGBA pixel assertions, `toDataURL('image/png')` header verification)
//! - `<template>` + `document.importNode(tpl.content, true)`, Shadow DOM (`open`/`closed`, `<slot>`),
//!   Custom Elements (`customElements.define` + lifecycle + `whenDefined`), `DOMParser`, `XMLSerializer`
//! - Web APIs: `History`, `URL`/`URLSearchParams`, `TextEncoder`/`TextDecoder`, `Blob`/`File`/`ArrayBuffer`/`DataView`,
//!   `structuredClone`, `AbortController`/`AbortSignal`, `MutationObserver`, `ResizeObserver`, `MessageChannel`,
//!   inline Blob Web Workers, `crypto.getRandomValues` & `crypto.subtle.digest('SHA-256', ...)`,
//!   `Intl.NumberFormat` & `Intl.DateTimeFormat`, `localStorage`/`sessionStorage`, `performance.now()`.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};
use base64::Engine as _;

#[test]
fn html5_compliance_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("html5_compliance");

    suite.run("html5_semantic_elements_details_summary_and_dialog", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>HTML5 Semantic & Interactive</title></head>
<body>
  <header id="hdr"><nav id="nav">Nav</nav></header>
  <main id="main">
    <article id="art">
      <section id="sec">
        <aside id="aside">Aside</aside>
        <figure id="fig"><figcaption id="figcap">Caption</figcaption></figure>
        <time id="tm" datetime="2026-12-28">Dec 28</time>
        <mark id="mk">Highlight</mark>
      </section>
    </article>
    <details id="det">
      <summary id="sum">More Info</summary>
      <p id="det-body">Expanded details content</p>
    </details>
    <dialog id="dlg">
      <p>Dialog Body</p>
    </dialog>
  </main>
  <footer id="ftr">Footer</footer>
</body>
</html>"#,
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const blockLandmarks = ['hdr', 'nav', 'main', 'art', 'sec', 'aside', 'ftr'];
            const landmarksOk = blockLandmarks.every((id) => {
              const el = document.getElementById(id);
              return el instanceof HTMLElement && getComputedStyle(el).display === 'block';
            });
            const inlineSemanticsOk =
              document.getElementById('fig') instanceof HTMLElement &&
              document.getElementById('figcap') instanceof HTMLElement &&
              document.getElementById('tm') instanceof HTMLElement &&
              document.getElementById('mk') instanceof HTMLElement;

            // <details> / <summary> toggle + toggle event
            const det = document.getElementById('det');
            const sum = document.getElementById('sum');
            let toggleEvents = 0;
            det.addEventListener('toggle', () => { toggleEvents++; });
            const detInitial = det.open;
            sum.click();
            const detAfterClick1 = det.open && det.hasAttribute('open');
            sum.click();
            const detAfterClick2 = det.open;
            await new Promise((r) => setTimeout(r, 20));

            // <dialog>: show(), close(returnValue), showModal(), close()
            const dlg = document.getElementById('dlg');
            const isDialogEl = typeof HTMLDialogElement === 'function' && dlg instanceof HTMLDialogElement;
            const dlgInitialOpen = dlg.open;
            const dlgClosedDisplay = getComputedStyle(dlg).display;

            let closeEvents = 0;
            dlg.addEventListener('close', () => { closeEvents++; });

            dlg.show();
            const dlgAfterShow = dlg.open && getComputedStyle(dlg).display !== 'none';
            dlg.close('confirmed');
            const dlgAfterClose1 = { open: dlg.open, returnValue: dlg.returnValue };

            dlg.showModal();
            const dlgAfterShowModal = dlg.open;
            dlg.close('modal-done');
            const dlgAfterClose2 = { open: dlg.open, returnValue: dlg.returnValue };
            await new Promise((r) => setTimeout(r, 20));

            return {
              compatMode: document.compatMode,
              landmarksOk,
              inlineSemanticsOk,
              detInitial,
              detAfterClick1,
              detAfterClick2,
              toggleEvents,
              isDialogEl,
              dlgInitialOpen,
              dlgClosedDisplay,
              dlgAfterShow,
              dlgAfterClose1,
              dlgAfterShowModal,
              dlgAfterClose2,
              closeEvents,
            };
            "#,
        )?;

        assert_eq!(res["compatMode"], "CSS1Compat");
        assert_eq!(res["landmarksOk"], true);
        assert_eq!(res["inlineSemanticsOk"], true);
        assert_eq!(res["detInitial"], false);
        assert_eq!(res["detAfterClick1"], true);
        assert_eq!(res["detAfterClick2"], false);
        assert!(
            res["toggleEvents"].as_u64().unwrap_or(0) >= 1,
            "Expected <details> toggle event to fire: {res}"
        );
        assert_eq!(res["isDialogEl"], true);
        assert_eq!(res["dlgInitialOpen"], false);
        assert_eq!(res["dlgClosedDisplay"], "none");
        assert_eq!(res["dlgAfterShow"], true);
        assert_eq!(res["dlgAfterClose1"]["open"], false);
        assert_eq!(res["dlgAfterClose1"]["returnValue"], "confirmed");
        assert_eq!(res["dlgAfterShowModal"], true);
        assert_eq!(res["dlgAfterClose2"]["open"], false);
        assert_eq!(res["dlgAfterClose2"]["returnValue"], "modal-done");
        assert!(
            res["closeEvents"].as_u64().unwrap_or(0) >= 1,
            "Expected <dialog> close event to fire: {res}"
        );
        Ok(())
    });

    suite.run("html5_forms_and_constraint_validation_api", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<body>
  <form id="f">
    <input id="req" name="req" type="text" required minlength="4" maxlength="8" value="">
    <input id="pat" name="pat" type="text" pattern="[A-Z]{3}-[0-9]{2}" value="bad">
    <input id="eml" name="eml" type="email" required value="not-an-email">
    <input id="num" name="num" type="number" min="10" max="50" step="5" value="5">
    <input id="dis" name="dis" type="text" required disabled value="">
  </form>
</body>
</html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const form = document.getElementById('f');
            const req = document.getElementById('req');
            const pat = document.getElementById('pat');
            const eml = document.getElementById('eml');
            const num = document.getElementById('num');
            const dis = document.getElementById('dis');

            const initialFormValid = form.checkValidity();

            // 1. required + minlength/maxlength IDL reflection
            const reqMissing = !req.checkValidity() && req.validity.valueMissing;
            const minLenProp = req.minLength;
            const maxLenProp = req.maxLength;
            req.value = 'valid1';
            const reqNowValid = req.checkValidity() && req.validity.valid;

            // 2. pattern validation
            const patBad = !pat.checkValidity() && pat.validity.patternMismatch;
            pat.value = 'AST-42';
            const patGood = pat.checkValidity();

            // 3. email validation
            const emlBad = !eml.checkValidity() && eml.validity.typeMismatch;
            eml.value = 'compliance@astralis.browser';
            const emlGood = eml.checkValidity();

            // 4. number min / max / step validation
            const numUnder = !num.checkValidity() && num.validity.rangeUnderflow;
            num.value = '55';
            const numOver = !num.checkValidity() && num.validity.rangeOverflow;
            num.value = '17';
            const numStepBad = !num.checkValidity() && num.validity.stepMismatch;
            num.value = '25';
            const numGood = num.checkValidity();

            // 5. disabled controls are barred from constraint validation
            const disWillValidate = dis.willValidate;
            const disCheckValid = dis.checkValidity();

            // 6. All valid now
            const allValidBeforeCustom = form.checkValidity();

            // 7. setCustomValidity + clearing it
            req.setCustomValidity('Must not be reserved');
            const customErr = {
              valid: req.checkValidity(),
              customError: req.validity.customError,
              msg: req.validationMessage,
              formValid: form.checkValidity(),
            };
            req.setCustomValidity('');
            const clearedCustom = req.checkValidity() && form.checkValidity() && req.validationMessage === '';

            // 8. FormData excludes disabled inputs and includes valid ones
            const fd = Object.fromEntries(new FormData(form).entries());

            return {
              initialFormValid,
              reqMissing,
              minLenProp,
              maxLenProp,
              reqNowValid,
              patBad,
              patGood,
              emlBad,
              emlGood,
              numUnder,
              numOver,
              numStepBad,
              numGood,
              disWillValidate,
              disCheckValid,
              allValidBeforeCustom,
              customErr,
              clearedCustom,
              fd,
            };
            "#,
        )?;

        assert_eq!(res["initialFormValid"], false);
        assert_eq!(res["reqMissing"], true);
        assert_eq!(res["minLenProp"], 4);
        assert_eq!(res["maxLenProp"], 8);
        assert_eq!(res["reqNowValid"], true);
        assert_eq!(res["patBad"], true);
        assert_eq!(res["patGood"], true);
        assert_eq!(res["emlBad"], true);
        assert_eq!(res["emlGood"], true);
        assert_eq!(res["numUnder"], true);
        assert_eq!(res["numOver"], true);
        assert_eq!(res["numStepBad"], true);
        assert_eq!(res["numGood"], true);
        assert_eq!(res["disWillValidate"], false);
        assert_eq!(res["disCheckValid"], true);
        assert_eq!(res["allValidBeforeCustom"], true);
        assert_eq!(res["customErr"]["valid"], false);
        assert_eq!(res["customErr"]["customError"], true);
        assert_eq!(res["customErr"]["msg"], "Must not be reserved");
        assert_eq!(res["customErr"]["formValid"], false);
        assert_eq!(res["clearedCustom"], true);
        assert_eq!(res["fd"]["req"], "valid1");
        assert_eq!(res["fd"]["pat"], "AST-42");
        assert_eq!(res["fd"]["eml"], "compliance@astralis.browser");
        assert_eq!(res["fd"]["num"], "25");
        assert!(res["fd"].get("dis").is_none());
        Ok(())
    });

    suite.run("html5_canvas_2d_paths_gradients_transforms_alpha_getimagedata_todataurl", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html><body>
  <canvas id="cv" width="200" height="120"></canvas>
</body></html>"#,
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const canvas = document.getElementById('cv');
            const ctx = canvas.getContext('2d');
            const px = (x, y) => Array.from(ctx.getImageData(x, y, 1, 1).data);

            // 1. fillRect
            ctx.fillStyle = 'rgb(10, 20, 30)';
            ctx.fillRect(0, 0, 40, 40);
            const pFill = px(15, 15);

            // 2. Path + arc (circle centered at (70, 20), radius 15)
            ctx.beginPath();
            ctx.arc(70, 20, 15, 0, Math.PI * 2);
            ctx.closePath();
            ctx.fillStyle = 'rgb(250, 100, 0)';
            ctx.fill();
            const pArcIn = px(70, 20);
            const pArcOut = px(51, 2);

            // 3. Linear gradient from x=100 (red) to x=199 (blue) at y=0..40
            const grad = ctx.createLinearGradient(100, 0, 200, 0);
            grad.addColorStop(0, 'rgb(255, 0, 0)');
            grad.addColorStop(1, 'rgb(0, 0, 255)');
            ctx.fillStyle = grad;
            ctx.fillRect(100, 0, 100, 40);
            const pGradLeft = px(101, 20);
            const pGradMid = px(150, 20);
            const pGradRight = px(198, 20);

            // 4. Transforms + save()/restore()
            ctx.save();
            ctx.translate(20, 70);
            ctx.scale(2, 2);
            ctx.fillStyle = 'rgb(0, 220, 40)';
            ctx.fillRect(0, 0, 15, 15); // covers (20..50, 70..100)
            ctx.restore();
            // After restore(), transform is back to identity -> (5, 70) is outside transformed rect
            ctx.fillStyle = 'rgb(90, 90, 90)';
            ctx.fillRect(0, 105, 10, 10);
            const pTrans = px(35, 85);
            const pPostRestore = px(5, 110);

            // 5. globalAlpha compositing: solid blue base + 50% red overlay at (100..140, 60..100)
            ctx.fillStyle = 'rgb(0, 0, 255)';
            ctx.fillRect(100, 60, 40, 40);
            ctx.save();
            ctx.globalAlpha = 0.5;
            ctx.fillStyle = 'rgb(255, 0, 0)';
            ctx.fillRect(100, 60, 40, 40);
            ctx.restore();
            const pAlpha = px(120, 80);

            // 6. toDataURL('image/png')
            const dataUrl = canvas.toDataURL('image/png');

            return {
              pFill,
              pArcIn,
              pArcOut,
              pGradLeft,
              pGradMid,
              pGradRight,
              pTrans,
              pPostRestore,
              pAlpha,
              dataUrl,
            };
            "#,
        )?;

        assert_eq!(res["pFill"], serde_json::json!([10, 20, 30, 255]));
        assert_eq!(res["pArcIn"], serde_json::json!([250, 100, 0, 255]));
        assert_eq!(res["pArcOut"], serde_json::json!([0, 0, 0, 0]));

        // Linear gradient left -> mid -> right
        let gl = res["pGradLeft"].as_array().unwrap();
        let gm = res["pGradMid"].as_array().unwrap();
        let gr = res["pGradRight"].as_array().unwrap();
        assert!(gl[0].as_i64().unwrap() > 240 && gl[2].as_i64().unwrap() < 15, "grad left: {gl:?}");
        assert!(
            (gm[0].as_i64().unwrap() - 128).abs() <= 10
                && (gm[2].as_i64().unwrap() - 128).abs() <= 10,
            "grad mid should be ~purple (128,0,128): {gm:?}"
        );
        assert!(gr[0].as_i64().unwrap() < 15 && gr[2].as_i64().unwrap() > 240, "grad right: {gr:?}");

        // save/transform/restore
        assert_eq!(res["pTrans"], serde_json::json!([0, 220, 40, 255]));
        assert_eq!(res["pPostRestore"], serde_json::json!([90, 90, 90, 255]));

        // globalAlpha = 0.5 red over solid blue => ~(128, 0, 128, 255)
        let pa = res["pAlpha"].as_array().unwrap();
        assert!(
            (pa[0].as_i64().unwrap() - 128).abs() <= 6
                && pa[1].as_i64().unwrap() <= 2
                && (pa[2].as_i64().unwrap() - 128).abs() <= 6
                && pa[3].as_i64().unwrap() == 255,
            "Expected globalAlpha blend ~(128, 0, 128, 255), got {pa:?}"
        );

        // toDataURL produces valid base64 PNG with 8-byte PNG signature
        let data_url = res["dataUrl"].as_str().expect("dataUrl string");
        let b64 = data_url
            .strip_prefix("data:image/png;base64,")
            .ok_or_else(|| format!("Unexpected toDataURL prefix: {}", &data_url[..data_url.len().min(40)]))?;
        let png_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("Invalid base64 in toDataURL: {e}"))?;
        assert!(
            png_bytes.len() > 24 && &png_bytes[..8] == b"\x89PNG\r\n\x1a\n",
            "Expected valid PNG magic bytes from toDataURL()"
        );
        Ok(())
    });

    suite.run("html5_template_importnode_shadow_dom_custom_elements_domparser_xmlserializer", || {
        let view = harness.load_html(
            r#"<!DOCTYPE html>
<html>
<body>
  <template id="card-tpl">
    <div class="tpl-item"><span class="tpl-title">Imported Card</span></div>
  </template>
  <div id="mount"></div>
  <div id="shadow-host"><b slot="hdr" id="s-hdr">Header</b><i id="s-body">Body</i></div>
  <astralis-chip id="pre-existing" label="upgraded"></astralis-chip>
</body>
</html>"#,
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // 1. <template> + document.importNode(tpl.content, true)
            const tpl = document.getElementById('card-tpl');
            const imported = document.importNode(tpl.content, true);
            const mount = document.getElementById('mount');
            mount.appendChild(imported);
            const importedTitle = mount.querySelector('.tpl-item .tpl-title')?.textContent;
            const ownerMatches = mount.querySelector('.tpl-item')?.ownerDocument === document;

            // 2. Shadow DOM open mode + named & default <slot> + event composition
            const host = document.getElementById('shadow-host');
            const sr = host.attachShadow({ mode: 'open' });
            sr.innerHTML = '<div id="inner"><slot name="hdr"></slot><slot></slot></div>';
            const hdrSlot = sr.querySelector('slot[name="hdr"]');
            const defSlot = sr.querySelector('slot:not([name])');
            const assignedHdr = hdrSlot.assignedElements().map((e) => e.id);
            const assignedDef = defSlot.assignedElements().map((e) => e.id);

            let heardComposed = false;
            let heardNonComposed = false;
            host.addEventListener('ev-comp', () => { heardComposed = true; });
            host.addEventListener('ev-local', () => { heardNonComposed = true; });
            sr.getElementById('inner').dispatchEvent(new CustomEvent('ev-comp', { bubbles: true, composed: true }));
            sr.getElementById('inner').dispatchEvent(new CustomEvent('ev-local', { bubbles: true, composed: false }));

            // 3. Custom Elements: define + whenDefined + upgrade of pre-existing element
            const log = [];
            class AstralisChip extends HTMLElement {
              static get observedAttributes() { return ['label']; }
              connectedCallback() { log.push(`connected:${this.getAttribute('label')}`); }
              attributeChangedCallback(name, oldV, newV) { log.push(`attr:${name}:${oldV}->${newV}`); }
            }
            const whenP = customElements.whenDefined('astralis-chip');
            customElements.define('astralis-chip', AstralisChip);
            await whenP;
            const pre = document.getElementById('pre-existing');
            pre.setAttribute('label', 'updated');
            const upgradedOk = pre instanceof AstralisChip;

            return {
              importedTitle,
              ownerMatches,
              shadowExposed: host.shadowRoot === sr,
              assignedHdr,
              assignedDef,
              heardComposed,
              heardNonComposed,
              upgradedOk,
              log,
            };
            "#,
        )?;

        assert_eq!(res["importedTitle"], "Imported Card");
        assert_eq!(res["ownerMatches"], true);
        assert_eq!(res["shadowExposed"], true);
        assert_eq!(res["assignedHdr"], serde_json::json!(["s-hdr"]));
        assert_eq!(res["assignedDef"], serde_json::json!(["s-body"]));
        assert_eq!(res["heardComposed"], true);
        assert_eq!(res["heardNonComposed"], false);
        assert_eq!(res["upgradedOk"], true);
        assert_eq!(
            res["log"],
            serde_json::json!([
                "attr:label:null->upgraded",
                "connected:upgraded",
                "attr:label:upgraded->updated"
            ])
        );

        // 4. DOMParser (HTML & XML) + XMLSerializer roundtrip (evaluated synchronously)
        let parse_res = harness.eval_json(
            &view,
            r#"
            const parser = new DOMParser();
            const parsedHtml = parser.parseFromString('<section><h2 id="p-h2">Parsed HTML</h2></section>', 'text/html');
            const parsedHtmlText = parsedHtml.getElementById('p-h2')?.textContent;

            const parsedXml = parser.parseFromString('<root attr="42"><item>hello</item></root>', 'application/xml');
            const xmlAttr = parsedXml.documentElement.getAttribute('attr');
            const xmlItem = parsedXml.querySelector('item')?.textContent;
            const serializedXml = new XMLSerializer().serializeToString(parsedXml);
            return { parsedHtmlText, xmlAttr, xmlItem, serializedXml };
            "#,
        )?;

        assert_eq!(parse_res["parsedHtmlText"], "Parsed HTML");
        assert_eq!(parse_res["xmlAttr"], "42");
        assert_eq!(parse_res["xmlItem"], "hello");
        let ser = parse_res["serializedXml"].as_str().unwrap_or("");
        assert!(
            ser.contains("<root attr=\"42\">") && ser.contains("<item>hello</item>"),
            "Unexpected XMLSerializer output: {ser}"
        );
        Ok(())
    });

    suite.run("html5_web_apis_history_url_encoding_binary_structuredclone_abort", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Web APIs</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // 1. History pushState / replaceState
            history.pushState({ step: 1 }, '', '/compliance/step-1?k=v#top');
            const hist1 = { path: location.pathname, search: location.search, hash: location.hash, state: history.state };
            history.replaceState({ step: 2 }, '', '/compliance/step-2');
            const hist2 = { path: location.pathname, state: history.state };

            // 2. URL & URLSearchParams
            const u = new URL('../target?z=9&a=1&a=2', 'https://example.org/dir/sub/index.html');
            u.searchParams.sort();
            const urlInfo = {
              href: u.href,
              allA: u.searchParams.getAll('a'),
              str: u.searchParams.toString(),
            };

            // 3. TextEncoder / TextDecoder
            const enc = new TextEncoder();
            const raw = enc.encode('HTML5 ✨ naïve');
            const decoded = new TextDecoder('utf-8').decode(raw);
            let fatalThrew = false;
            try { new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array([0xff, 0xfe])); }
            catch (e) { fatalThrew = e instanceof TypeError; }

            // 4. Blob / File / ArrayBuffer / DataView
            const ab = new ArrayBuffer(12);
            const dv = new DataView(ab);
            dv.setUint32(0, 0x12345678, false); // big-endian
            dv.setUint32(4, 0x12345678, true);  // little-endian
            dv.setFloat32(8, 3.5, true);
            const dvCheck = {
              be: dv.getUint32(0, false),
              beByte0: new Uint8Array(ab)[0],
              leByte0: new Uint8Array(ab)[4],
              f32: dv.getFloat32(8, true),
            };
            const blob = new Blob(['Hello ', 'Astralis!'], { type: 'text/plain' });
            const slicedText = await blob.slice(6).text();
            const file = new File([ab], 'sample.bin', { type: 'application/octet-stream' });
            const fileBufLen = (await file.arrayBuffer()).byteLength;

            // 5. structuredClone with circular ref & ArrayBuffer transfer
            const xfer = new Uint8Array([11, 22, 33, 44]).buffer;
            const srcObj = { map: new Map([['n', 99]]), set: new Set([1, 2]), buf: xfer };
            srcObj.self = srcObj;
            const cloned = structuredClone(srcObj, { transfer: [xfer] });
            const cloneInfo = {
              circular: cloned.self === cloned,
              mapVal: cloned.map.get('n'),
              setSize: cloned.set.size,
              srcDetached: xfer.byteLength === 0,
              clonedBytes: Array.from(new Uint8Array(cloned.buf)),
            };

            // 6. AbortController / AbortSignal
            const ac = new AbortController();
            let abortEventReason = null;
            ac.signal.addEventListener('abort', () => { abortEventReason = ac.signal.reason; });
            const abortedBefore = ac.signal.aborted;
            ac.abort('cancelled-by-test');
            const abortInfo = {
              abortedBefore,
              abortedAfter: ac.signal.aborted,
              reason: ac.signal.reason,
              abortEventReason,
              staticAborted: AbortSignal.abort('instant').aborted,
            };

            return {
              hist1,
              hist2,
              urlInfo,
              decoded,
              fatalThrew,
              dvCheck,
              slicedText,
              fileName: file.name,
              fileBufLen,
              cloneInfo,
              abortInfo,
            };
            "#,
        )?;

        assert_eq!(res["hist1"]["path"], "/compliance/step-1");
        assert_eq!(res["hist1"]["search"], "?k=v");
        assert_eq!(res["hist1"]["hash"], "#top");
        assert_eq!(res["hist1"]["state"]["step"], 1);
        assert_eq!(res["hist2"]["path"], "/compliance/step-2");
        assert_eq!(res["hist2"]["state"]["step"], 2);

        assert_eq!(res["urlInfo"]["href"], "https://example.org/dir/target?a=1&a=2&z=9");
        assert_eq!(res["urlInfo"]["allA"], serde_json::json!(["1", "2"]));
        assert_eq!(res["urlInfo"]["str"], "a=1&a=2&z=9");

        assert_eq!(res["decoded"], "HTML5 ✨ naïve");
        assert_eq!(res["fatalThrew"], true);

        assert_eq!(res["dvCheck"]["be"], 0x12345678);
        assert_eq!(res["dvCheck"]["beByte0"], 0x12);
        assert_eq!(res["dvCheck"]["leByte0"], 0x78);
        assert_eq!(res["dvCheck"]["f32"], 3.5);
        assert_eq!(res["slicedText"], "Astralis!");
        assert_eq!(res["fileName"], "sample.bin");
        assert_eq!(res["fileBufLen"], 12);

        assert_eq!(res["cloneInfo"]["circular"], true);
        assert_eq!(res["cloneInfo"]["mapVal"], 99);
        assert_eq!(res["cloneInfo"]["setSize"], 2);
        assert_eq!(res["cloneInfo"]["srcDetached"], true);
        assert_eq!(res["cloneInfo"]["clonedBytes"], serde_json::json!([11, 22, 33, 44]));

        assert_eq!(res["abortInfo"]["abortedBefore"], false);
        assert_eq!(res["abortInfo"]["abortedAfter"], true);
        assert_eq!(res["abortInfo"]["reason"], "cancelled-by-test");
        assert_eq!(res["abortInfo"]["abortEventReason"], "cancelled-by-test");
        assert_eq!(res["abortInfo"]["staticAborted"], true);
        Ok(())
    });

    suite.run("html5_observers_messaging_workers_crypto_intl_storage_performance", || {
        let (view, delegate) = harness.load_html_with_delegate(
            r#"<!DOCTYPE html>
<html>
<head><style>#rz-target { width: 80px; height: 40px; }</style></head>
<body>
  <div id="mut-target"></div>
  <div id="rz-target"></div>
</body>
</html>"#,
        )?;

        harness.wait_for_frame(&view, &delegate)?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // 1. MutationObserver (childList + attributes + attributeOldValue)
            const mutTarget = document.getElementById('mut-target');
            mutTarget.setAttribute('data-state', 'init');
            const mutRecords = await new Promise((resolve) => {
              const out = [];
              const mo = new MutationObserver((list) => {
                for (const m of list) {
                  out.push({ type: m.type, attr: m.attributeName, oldVal: m.oldValue, added: m.addedNodes.length });
                }
                mo.disconnect();
                resolve(out);
              });
              mo.observe(mutTarget, { childList: true, attributes: true, attributeOldValue: true });
              mutTarget.setAttribute('data-state', 'changed');
              mutTarget.appendChild(document.createElement('span'));
            });

            // 2. ResizeObserver
            const rzEl = document.getElementById('rz-target');
            const rzWidths = await new Promise((resolve) => {
              const seen = [];
              const ro = new ResizeObserver((entries) => {
                for (const e of entries) seen.push(Math.round(e.contentRect.width));
                if (seen.includes(190)) {
                  ro.disconnect();
                  resolve(seen);
                } else {
                  rzEl.style.width = '190px';
                }
              });
              ro.observe(rzEl);
            });

            // 3. MessageChannel bidirectional roundtrip
            const mcReply = await new Promise((resolve) => {
              const ch = new MessageChannel();
              ch.port1.onmessage = (e) => resolve(e.data);
              ch.port2.onmessage = (e) => ch.port2.postMessage({ echo: e.data.msg.toUpperCase(), n: e.data.n + 1 });
              ch.port1.postMessage({ msg: 'ping', n: 41 });
            });

            // 4. Inline Blob Web Worker roundtrip
            const workerBlob = new Blob([`
              self.onmessage = (e) => {
                self.postMessage({ sum: e.data.a + e.data.b, ok: true });
              };
            `], { type: 'application/javascript' });
            const workerUrl = URL.createObjectURL(workerBlob);
            const worker = new Worker(workerUrl);
            let workerReply;
            try {
              workerReply = await new Promise((resolve, reject) => {
                worker.onerror = (err) => reject(new Error(err.message || 'Worker error'));
                worker.onmessage = (e) => resolve(e.data);
                worker.postMessage({ a: 19, b: 23 });
              });
            } finally {
              worker.terminate();
              URL.revokeObjectURL(workerUrl);
            }

            // 5. crypto.getRandomValues + crypto.subtle.digest('SHA-256', 'abc')
            const rnd = new Uint8Array(32);
            crypto.getRandomValues(rnd);
            const rndNonZero = rnd.some((b) => b !== 0);
            const digestBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('abc'));
            const sha256Hex = Array.from(new Uint8Array(digestBuf))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');

            // 6. Intl.NumberFormat & Intl.DateTimeFormat
            const numEn = new Intl.NumberFormat('en-US', { minimumFractionDigits: 2 }).format(12345.6);
            const dateParts = new Intl.DateTimeFormat('en-US', {
              timeZone: 'UTC',
              year: 'numeric',
              month: '2-digit',
              day: '2-digit',
            }).format(new Date(Date.UTC(2026, 11, 28, 12, 0, 0)));

            // 7. localStorage & sessionStorage isolation and CRUD
            localStorage.clear();
            sessionStorage.clear();
            localStorage.setItem('k1', 'local-val');
            sessionStorage.setItem('k1', 'session-val');
            sessionStorage.setItem('k2', 'only-session');
            const storageInfo = {
              localK1: localStorage.getItem('k1'),
              localK2: localStorage.getItem('k2'),
              sessionK1: sessionStorage.getItem('k1'),
              sessionLen: sessionStorage.length,
            };
            localStorage.removeItem('k1');
            storageInfo.localAfterRemove = localStorage.getItem('k1');

            // 8. performance.now()
            const t0 = performance.now();
            await new Promise((r) => setTimeout(r, 10));
            const t1 = performance.now();

            return {
              mutRecords,
              rzWidths,
              mcReply,
              workerReply,
              rndNonZero,
              sha256Hex,
              numEn,
              dateParts,
              storageInfo,
              perfMonotonic: Number.isFinite(t0) && Number.isFinite(t1) && t1 >= t0,
            };
            "#,
        )?;

        let mut_records = res["mutRecords"].as_array().unwrap();
        assert!(
            mut_records
                .iter()
                .any(|m| m["type"] == "attributes" && m["attr"] == "data-state" && m["oldVal"] == "init"),
            "Expected attribute mutation with oldValue='init': {mut_records:?}"
        );
        assert!(
            mut_records.iter().any(|m| m["type"] == "childList" && m["added"] == 1),
            "Expected childList mutation: {mut_records:?}"
        );

        let rz_widths = res["rzWidths"].as_array().unwrap();
        assert!(
            rz_widths.iter().any(|w| w.as_i64() == Some(190)),
            "Expected ResizeObserver width 190: {rz_widths:?}"
        );

        assert_eq!(res["mcReply"]["echo"], "PING");
        assert_eq!(res["mcReply"]["n"], 42);
        assert_eq!(res["workerReply"]["sum"], 42);
        assert_eq!(res["workerReply"]["ok"], true);

        assert_eq!(res["rndNonZero"], true);
        // NIST FIPS 180-4 SHA-256("abc")
        assert_eq!(
            res["sha256Hex"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        assert_eq!(res["numEn"], "12,345.60");
        assert_eq!(res["dateParts"], "12/28/2026");

        assert_eq!(res["storageInfo"]["localK1"], "local-val");
        assert!(res["storageInfo"]["localK2"].is_null());
        assert_eq!(res["storageInfo"]["sessionK1"], "session-val");
        assert_eq!(res["storageInfo"]["sessionLen"], 2);
        assert!(res["storageInfo"]["localAfterRemove"].is_null());

        assert_eq!(res["perfMonotonic"], true);
        Ok(())
    });

    suite.finish();
}
