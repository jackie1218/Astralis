//! Headless Servo Integration & Regression Test Suite for Astralis v0.1.13 Fixes.
//!
//! Covers all v0.1.13 user-reported fixes end-to-end against live headless Servo WebViews:
//! 1. **CSS Transition & Animation Terminal Restyle** (Slop New York `#loading-overlay` fix):
//!    - Verifies elements transitioning `opacity` / `visibility` receive a final style pass upon
//!      `Running -> Finished` so `getComputedStyle(el).opacity === "0"` and `visibility === "hidden"`.
//!    - Verifies `@keyframes` animations with `animation-fill-mode: forwards` reach terminal styles.
//! 2. **`document.all` (`HTMLAllCollection` / `[[IsHTMLDDA]]`)** (YouTube Polymer Resin fix):
//!    - Verifies `typeof document.all === "undefined"`, `Boolean(document.all) === false`,
//!      loose equality (`== undefined`, `== null`), strict inequality (`!== undefined`, `!== null`),
//!      and exact Polymer Resin sanitizer guard `(v || v === document.all)` rejecting `undefined`.
//!    - Verifies live indexing, `item()`, `namedItem()`, and callable `document.all(...)` semantics.
//! 3. **IndexedDB Unload/Reload Transaction Recovery** (YouTube sidebar `YtIdbMeta` deadlock fix):
//!    - Opens an IndexedDB database on an `http://127.0.0.1` origin, seeds a record, starts an
//!      in-flight `readwrite` transaction, and immediately navigates/reloads to a second page on the
//!      same origin mid-transaction.
//!    - Verifies the reloaded page opens the same DB and completes a `readwrite` put/get cleanly
//!      without hanging on the unloaded document's orphaned transaction.
//! 4. **GStreamer Media Backend Default Support**:
//!    - Verifies `<video>`/`<audio>` elements instantiate cleanly, report real codec support via
//!      `canPlayType` for H.264/MP4, VP9/Opus/WebM, and MP3 when built with `media-gstreamer`, and
//!      reject bogus MIME types with `""`.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, WebViewOptions};

pub fn run(harness: &SpecHarness) {
    let mut suite = SpecSuiteRunner::new("v0113_regressions");

    // =========================================================================
    // 1. CSS TRANSITION & ANIMATION TERMINAL RESTYLE
    // =========================================================================
    suite.run("css_transition_and_animation_reach_terminal_styles", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  #overlay {
    width: 200px;
    height: 120px;
    background: #111;
    opacity: 1;
    visibility: visible;
    transition: opacity 60ms linear, visibility 60ms linear;
  }
  #overlay.hidden {
    opacity: 0;
    visibility: hidden;
  }
  @keyframes fadeOutForwards {
    from { opacity: 1; }
    to   { opacity: 0; }
  }
  #anim-box {
    width: 80px;
    height: 80px;
    opacity: 1;
  }
  #anim-box.go {
    animation: fadeOutForwards 60ms linear forwards;
  }
</style>
</head>
<body>
  <div id="overlay">Loading...</div>
  <div id="anim-box">Anim</div>
</body>
</html>"#;

        let view = harness.load_html(html)?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const overlay = document.getElementById('overlay');
            const animBox = document.getElementById('anim-box');

            // Flush initial layout so transitions start from the initial computed values.
            const beforeOpacity = getComputedStyle(overlay).opacity;
            const beforeVis = getComputedStyle(overlay).visibility;
            overlay.getBoundingClientRect();

            const transitionEndedProps = [];
            let animEnded = false;

            const doneTransition = new Promise((resolve) => {
              overlay.addEventListener('transitionend', (ev) => {
                transitionEndedProps.push(ev.propertyName);
                if (transitionEndedProps.includes('opacity')) {
                  resolve();
                }
              });
              setTimeout(resolve, 1500);
            });

            const doneAnim = new Promise((resolve) => {
              animBox.addEventListener('animationend', () => {
                animEnded = true;
                resolve();
              });
              setTimeout(resolve, 1500);
            });

            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            overlay.classList.add('hidden');
            animBox.classList.add('go');

            await Promise.all([doneTransition, doneAnim]);
            // Wait two animation frames so the final post-Finished restyle commits.
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));

            return {
              beforeOpacity,
              beforeVis,
              afterOpacity: getComputedStyle(overlay).opacity,
              afterVis: getComputedStyle(overlay).visibility,
              transitionEndedProps,
              animEnded,
              animAfterOpacity: getComputedStyle(animBox).opacity,
            };
            "#,
        )?;

        assert_eq!(res["beforeOpacity"], "1");
        assert_eq!(res["beforeVis"], "visible");
        assert_eq!(
            res["afterOpacity"], "0",
            "Finished CSS opacity transition must reach terminal opacity '0', got {res}"
        );
        assert_eq!(
            res["afterVis"], "hidden",
            "Finished CSS visibility transition must reach terminal visibility 'hidden', got {res}"
        );
        assert!(
            res["transitionEndedProps"]
                .as_array()
                .is_some_and(|a| !a.is_empty()),
            "transitionend event must fire, got {res}"
        );
        assert_eq!(
            res["animEnded"], true,
            "animationend event must fire, got {res}"
        );
        assert_eq!(
            res["animAfterOpacity"], "0",
            "Finished forwards CSS animation must reach terminal opacity '0', got {res}"
        );
        Ok(())
    });

    // =========================================================================
    // 2. document.all (HTMLAllCollection / [[IsHTMLDDA]])
    // =========================================================================
    suite.run("document_all_is_htmldda_and_youtube_resin_guard", || {
        let html = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>document.all Spec</title></head>
<body>
  <div id="yt-item">Search Result</div>
  <a name="dup" id="dup-1">One</a>
  <a name="dup" id="dup-2">Two</a>
  <span name="non-named">Ignored</span>
</body>
</html>"#;

        let view = harness.load_html(html)?;
        let res = harness.eval_json(
            &view,
            r#"
            const all = document.all;
            // Exact YouTube Polymer Resin sanitizer guard pattern:
            //   const isTruthyOrAll = (v) => Boolean(v || v === document.all);
            // When document.all was missing (`undefined`), `undefined === document.all`
            // was `true`, causing Polymer to replace every undefined binding with
            // TrustedHTML("zClosurez") and hide all search results.
            const resinUndefined = Boolean(undefined || undefined === document.all);
            const resinNull = Boolean(null || null === document.all);
            const resinAll = Boolean(all || all === document.all);

            const byId = all.namedItem('yt-item');
            const byCallId = all('yt-item');
            const byDupNamed = all.namedItem('dup');
            const byDupCall = all('dup');

            return {
              typeofAll: typeof all,
              boolAll: Boolean(all),
              notAll: !all,
              looseEqUndef: all == undefined,
              looseEqNull: all == null,
              strictNeqUndef: all !== undefined,
              strictNeqNull: all !== null,
              strictEqSelf: all === document.all,
              undefStrictEqAll: undefined === all,
              nullStrictEqAll: null === all,
              resinUndefined,
              resinNull,
              resinAll,
              instanceOfAll: all instanceof HTMLAllCollection,
              length: all.length,
              firstIsHtml: all[0] === document.documentElement,
              itemZeroIsHtml: all.item(0) === document.documentElement,
              callZeroIsHtml: all(0) === document.documentElement,
              byIdText: byId ? byId.textContent : null,
              byCallIdSame: byCallId === byId,
              dupNamedIsCollection: byDupNamed instanceof HTMLCollection,
              dupNamedLen: byDupNamed ? byDupNamed.length : -1,
              dupCallLen: byDupCall ? byDupCall.length : -1,
              nonNamedSpanIsNull: all.namedItem('non-named') === null,
              missingNamedIsNull: all.namedItem('does-not-exist') === null,
              callNoArgsIsNull: all() === null,
            };
            "#,
        )?;

        assert_eq!(res["typeofAll"], "undefined");
        assert_eq!(res["boolAll"], false);
        assert_eq!(res["notAll"], true);
        assert_eq!(res["looseEqUndef"], true);
        assert_eq!(res["looseEqNull"], true);
        assert_eq!(res["strictNeqUndef"], true);
        assert_eq!(res["strictNeqNull"], true);
        assert_eq!(res["strictEqSelf"], true);
        assert_eq!(res["undefStrictEqAll"], false);
        assert_eq!(res["nullStrictEqAll"], false);
        assert_eq!(
            res["resinUndefined"], false,
            "YouTube Polymer Resin guard `(undefined || undefined === document.all)` must be false"
        );
        assert_eq!(res["resinNull"], false);
        assert_eq!(res["resinAll"], true);
        assert_eq!(res["instanceOfAll"], true);
        assert!(
            res["length"].as_u64().unwrap_or(0) >= 6,
            "Expected at least 6 elements in document.all, got {}",
            res["length"]
        );
        assert_eq!(res["firstIsHtml"], true);
        assert_eq!(res["itemZeroIsHtml"], true);
        assert_eq!(res["callZeroIsHtml"], true);
        assert_eq!(res["byIdText"], "Search Result");
        assert_eq!(res["byCallIdSame"], true);
        assert_eq!(res["dupNamedIsCollection"], true);
        assert_eq!(res["dupNamedLen"], 2);
        assert_eq!(res["dupCallLen"], 2);
        assert_eq!(res["nonNamedSpanIsNull"], true);
        assert_eq!(res["missingNamedIsNull"], true);
        assert_eq!(res["callNoArgsIsNull"], true);
        Ok(())
    });

    // =========================================================================
    // 3. INDEXEDDB UNLOAD / RELOAD NO-DEADLOCK RECOVERY
    // =========================================================================
    suite.run("indexeddb_unload_reload_does_not_deadlock", || {
        let writer_url = harness.server().register_html(
            "/v0113/idb-writer",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>IDB Writer</title></head>
<body><div id="status">init</div></body>
</html>"#,
        );
        let reloaded_url = harness.server().register_html(
            "/v0113/idb-reloaded",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>IDB Reloaded</title></head>
<body><div id="status">reloaded</div></body>
</html>"#,
        );

        let (view, delegate) = harness.open_webview(WebViewOptions::new(writer_url))?;

        // Seed the database, then open an active readwrite transaction and immediately
        // keep a write in flight right as the document navigates away (mirroring YouTube's
        // `&themeRefresh=1` dark-mode reload leaving `YtIdbMeta` txn 1 live during unload).
        let phase1 = harness.eval_async_json(
            &view,
            r#"
            const dbName = 'astralis_v0113_unload_db';
            const db = await new Promise((resolve, reject) => {
              const req = indexedDB.open(dbName, 1);
              req.onupgradeneeded = () => {
                const d = req.result;
                if (!d.objectStoreNames.contains('meta')) {
                  d.createObjectStore('meta', { keyPath: 'id' });
                }
              };
              req.onsuccess = () => resolve(req.result);
              req.onerror = () => reject(req.error);
            });

            // Commit a committed seed record first.
            await new Promise((resolve, reject) => {
              const tx = db.transaction('meta', 'readwrite');
              tx.objectStore('meta').put({ id: 'seed', value: 'before-unload' });
              tx.oncomplete = () => resolve();
              tx.onerror = () => reject(tx.error);
              tx.onabort = () => reject(new Error('seed aborted'));
            });

            // Hold DB connection open AND kick off a second readwrite transaction with
            // multiple writes right before unload without closing `db`.
            window.__leakedDb = db;
            const liveTx = db.transaction('meta', 'readwrite');
            const store = liveTx.objectStore('meta');
            for (let i = 0; i < 12; i++) {
              store.put({ id: 'inflight-' + i, value: 'x'.repeat(256) });
            }
            window.__liveTx = liveTx;
            return { seeded: true };
            "#,
        )?;
        assert_eq!(phase1["seeded"], true);

        // Immediately navigate the same WebView to a second page on the same origin,
        // forcing document unload while `__leakedDb` and `__liveTx` are still open.
        harness.navigate(&view, &delegate, reloaded_url)?;

        // Now open the exact same IndexedDB database on the reloaded document and perform
        // a readwrite put + get. Before the v0.1.13 fix, this hung forever waiting on the
        // unloaded document's stuck transaction.
        let phase2 = harness.eval_async_json(
            &view,
            r#"
            const dbName = 'astralis_v0113_unload_db';
            const db = await new Promise((resolve, reject) => {
              const req = indexedDB.open(dbName, 1);
              req.onsuccess = () => resolve(req.result);
              req.onerror = () => reject(req.error);
            });

            const result = await new Promise((resolve, reject) => {
              const tx = db.transaction('meta', 'readwrite');
              const store = tx.objectStore('meta');
              store.put({ id: 'post-reload', value: 'recovered-ok' });
              const getSeed = store.get('seed');
              const getNew = store.get('post-reload');
              tx.oncomplete = () => resolve({
                seed: getSeed.result ? getSeed.result.value : null,
                postReload: getNew.result ? getNew.result.value : null,
              });
              tx.onerror = () => reject(tx.error);
              tx.onabort = () => reject(new Error('post-reload tx aborted'));
            });
            db.close();
            return result;
            "#,
        )?;

        assert_eq!(
            phase2["seed"], "before-unload",
            "Seed record must survive unload/reload recovery, got {phase2}"
        );
        assert_eq!(
            phase2["postReload"], "recovered-ok",
            "Post-reload readwrite transaction must complete cleanly without deadlock, got {phase2}"
        );
        Ok(())
    });

    // =========================================================================
    // 4. GSTREAMER MEDIA BACKEND CODEC & MEDIA ELEMENT SUPPORT
    // =========================================================================
    suite.run("gstreamer_media_backend_codecs_and_elements", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><video id=\"v\"></video><audio id=\"a\"></audio></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const v = document.getElementById('v');
            const a = document.getElementById('a');
            return {
              hasCanPlayType: typeof v.canPlayType === 'function',
              mp4H264: v.canPlayType('video/mp4; codecs="avc1.42E01E"'),
              webmVp9: v.canPlayType('video/webm; codecs="vp9, opus"'),
              mp3: a.canPlayType('audio/mpeg'),
              ogg: a.canPlayType('audio/ogg; codecs="vorbis"'),
              bogus: v.canPlayType('video/x-astralis-unsupported-codec-999'),
              readyState: v.readyState,
              haveNothing: HTMLMediaElement.HAVE_NOTHING,
              networkEmpty: HTMLMediaElement.NETWORK_EMPTY,
            };
            "#,
        )?;

        assert_eq!(res["hasCanPlayType"], true);
        assert_eq!(res["bogus"], "", "Unsupported codec MIME must return empty string");
        assert_eq!(res["readyState"], res["haveNothing"]);

        let mp4 = res["mp4H264"].as_str().unwrap_or("");
        let webm = res["webmVp9"].as_str().unwrap_or("");
        let mp3 = res["mp3"].as_str().unwrap_or("");
        assert!(
            matches!(mp4, "probably" | "maybe"),
            "Expected GStreamer to support H.264/MP4, got `{mp4}` ({res})"
        );
        assert!(
            matches!(webm, "probably" | "maybe"),
            "Expected GStreamer to support VP9+Opus/WebM, got `{webm}` ({res})"
        );
        assert!(
            matches!(mp3, "probably" | "maybe"),
            "Expected GStreamer to support MP3 audio, got `{mp3}` ({res})"
        );

        Ok(())
    });

    suite.finish();
}
