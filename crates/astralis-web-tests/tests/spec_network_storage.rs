//! Web-Spec Conformance Suite 4: Fetch, XHR, WebSockets, Streams, Compression,
//! Web Storage, Cookies, IndexedDB, File API & Server-Sent Events.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};

#[test]
fn spec_network_storage_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("spec_network_storage");
    let ws_url = harness.server().ws_url();

    suite.run("fetch_api_get_post_headers_clone_and_abort", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Fetch</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // GET with query string & custom header + Response.clone()
            const getResp = await fetch('/api/echo?k=v1', {
              headers: { 'X-Astralis-Test': 'conformance-get' },
            });
            const clonedResp = getResp.clone();
            const getJson1 = await getResp.json();
            const getJson2 = await clonedResp.json();

            // POST JSON payload
            const postResp = await fetch('/api/echo', {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'X-Astralis-Mode': 'post-json',
              },
              body: JSON.stringify({ engine: 'servo', browser: 'astralis' }),
            });
            const postJson = await postResp.json();

            // AbortController cancellation against delayed endpoint
            const ac = new AbortController();
            const abortPromise = fetch('/api/delay?ms=4000', { signal: ac.signal });
            setTimeout(() => ac.abort(), 30);
            let abortedName = null;
            try {
              await abortPromise;
            } catch (err) {
              abortedName = err.name;
            }

            return {
              getOk: getResp.ok,
              getStatus: getResp.status,
              getMethod: getJson1.method,
              getQuery: getJson1.query,
              getHeader: getJson1.headers['x-astralis-test'],
              cloneMatches: JSON.stringify(getJson1) === JSON.stringify(getJson2),
              postMethod: postJson.method,
              postHeader: postJson.headers['x-astralis-mode'],
              postBody: JSON.parse(postJson.body),
              abortedName,
            };
            "#,
        )?;

        assert_eq!(res["getOk"], true);
        assert_eq!(res["getStatus"], 200);
        assert_eq!(res["getMethod"], "GET");
        assert_eq!(res["getQuery"], "k=v1");
        assert_eq!(res["getHeader"], "conformance-get");
        assert_eq!(res["cloneMatches"], true);
        assert_eq!(res["postMethod"], "POST");
        assert_eq!(res["postHeader"], "post-json");
        assert_eq!(res["postBody"]["engine"], "servo");
        assert_eq!(res["postBody"]["browser"], "astralis");
        assert_eq!(res["abortedName"], "AbortError");
        Ok(())
    });

    suite.run("xmlhttprequest_get_post_readystate_and_status", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>XHR</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const runXhr = (method, url, body) => new Promise((resolve, reject) => {
              const states = [];
              const xhr = new XMLHttpRequest();
              xhr.onreadystatechange = () => {
                states.push(xhr.readyState);
                if (xhr.readyState === XMLHttpRequest.DONE) {
                  resolve({
                    status: xhr.status,
                    states,
                    data: JSON.parse(xhr.responseText),
                  });
                }
              };
              xhr.onerror = () => reject(new Error('XHR network error'));
              xhr.open(method, url, true);
              xhr.setRequestHeader('X-Xhr-Client', 'astralis');
              xhr.send(body || null);
            });

            const getRes = await runXhr('GET', '/api/echo?via=xhr');
            const postRes = await runXhr('POST', '/api/echo', 'xhr-payload-body');
            return { getRes, postRes };
            "#,
        )?;

        assert_eq!(res["getRes"]["status"], 200);
        assert_eq!(res["getRes"]["data"]["method"], "GET");
        assert_eq!(res["getRes"]["data"]["query"], "via=xhr");
        assert_eq!(res["getRes"]["data"]["headers"]["x-xhr-client"], "astralis");
        let states = res["getRes"]["states"].as_array().unwrap();
        assert_eq!(states.last().and_then(|v| v.as_i64()), Some(4));

        assert_eq!(res["postRes"]["status"], 200);
        assert_eq!(res["postRes"]["data"]["method"], "POST");
        assert_eq!(res["postRes"]["data"]["body"], "xhr-payload-body");
        Ok(())
    });

    suite.run("websockets_live_text_and_binary_echo", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>WebSockets</body></html>")?;

        let script = format!(
            r#"
            const wsUrl = {ws_url:?};
            const result = await new Promise((resolve, reject) => {{
              const ws = new WebSocket(wsUrl);
              ws.binaryType = 'arraybuffer';
              let textReply = null;
              let binReply = null;

              ws.onerror = () => reject(new Error('WebSocket error'));
              ws.onopen = () => {{
                ws.send('hello-astralis-ws');
              }};
              ws.onmessage = (ev) => {{
                if (typeof ev.data === 'string') {{
                  textReply = ev.data;
                  ws.send(new Uint8Array([1, 2, 3, 250, 255]).buffer);
                }} else if (ev.data instanceof ArrayBuffer) {{
                  binReply = Array.from(new Uint8Array(ev.data));
                  ws.close(1000, 'done');
                }}
              }};
              ws.onclose = (ev) => {{
                resolve({{
                  textReply,
                  binReply,
                  closeCode: ev.code,
                  readyState: ws.readyState,
                }});
              }};
            }});
            return result;
            "#
        );

        let res = harness.eval_async_json(&view, &script)?;
        assert_eq!(res["textReply"], "hello-astralis-ws");
        assert_eq!(res["binReply"], serde_json::json!([1, 2, 3, 250, 255]));
        assert_eq!(res["closeCode"], 1000);
        assert_eq!(res["readyState"], 3);
        Ok(())
    });

    suite.run("streams_readable_writable_transform_pipe_through", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Streams</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const readable = new ReadableStream({
              start(controller) {
                controller.enqueue('alpha');
                controller.enqueue('beta');
                controller.enqueue('gamma');
                controller.close();
              },
            });

            const upperTransform = new TransformStream({
              transform(chunk, controller) {
                controller.enqueue(chunk.toUpperCase());
              },
            });

            const collected = [];
            const writable = new WritableStream({
              write(chunk) {
                collected.push(chunk);
              },
            });

            await readable.pipeThrough(upperTransform).pipeTo(writable);
            return { collected };
            "#,
        )?;

        assert_eq!(
            res["collected"],
            serde_json::json!(["ALPHA", "BETA", "GAMMA"])
        );
        Ok(())
    });

    suite.run("compression_streams_gzip_roundtrip", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Compression</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const original = 'Astralis Web-Spec Conformance gzip payload! '.repeat(40);
            const rawBytes = new TextEncoder().encode(original);

            const compressedStream = new Blob([rawBytes])
              .stream()
              .pipeThrough(new CompressionStream('gzip'));
            const compressedBuf = new Uint8Array(await new Response(compressedStream).arrayBuffer());

            const decompressedStream = new Blob([compressedBuf])
              .stream()
              .pipeThrough(new DecompressionStream('gzip'));
            const decompressedText = await new Response(decompressedStream).text();

            return {
              rawLen: rawBytes.length,
              compressedLen: compressedBuf.length,
              gzipMagic: [compressedBuf[0], compressedBuf[1]],
              matches: decompressedText === original,
            };
            "#,
        )?;

        assert_eq!(res["matches"], true);
        assert_eq!(res["gzipMagic"], serde_json::json!([0x1f, 0x8b]));
        assert!(
            res["compressedLen"].as_u64().unwrap() < res["rawLen"].as_u64().unwrap(),
            "Expected gzip output to be smaller than input: {res}"
        );
        Ok(())
    });

    suite.run("web_storage_local_and_session", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>WebStorage</body></html>")?;

        let res = harness.eval_json(
            &view,
            r#"
            localStorage.clear();
            sessionStorage.clear();

            localStorage.setItem('theme', 'astralis-dark');
            localStorage.setItem('zoom', '110');
            const localLenAfterSet = localStorage.length;
            const localTheme = localStorage.getItem('theme');
            localStorage.removeItem('zoom');
            const localAfterRemove = { len: localStorage.length, zoom: localStorage.getItem('zoom') };
            localStorage.clear();
            const localAfterClear = localStorage.length;

            sessionStorage.setItem('tabState', 'active');
            sessionStorage.setItem('scrollY', '240');
            const sessLenAfterSet = sessionStorage.length;
            const sessVal = sessionStorage.getItem('tabState');
            sessionStorage.removeItem('scrollY');
            const sessLenAfterRemove = sessionStorage.length;
            sessionStorage.clear();
            const sessAfterClear = sessionStorage.length;

            return {
              localLenAfterSet,
              localTheme,
              localAfterRemove,
              localAfterClear,
              sessLenAfterSet,
              sessVal,
              sessLenAfterRemove,
              sessAfterClear,
            };
            "#,
        )?;

        assert_eq!(res["localLenAfterSet"], 2);
        assert_eq!(res["localTheme"], "astralis-dark");
        assert_eq!(res["localAfterRemove"]["len"], 1);
        assert!(res["localAfterRemove"]["zoom"].is_null());
        assert_eq!(res["localAfterClear"], 0);

        assert_eq!(res["sessLenAfterSet"], 2);
        assert_eq!(res["sessVal"], "active");
        assert_eq!(res["sessLenAfterRemove"], 1);
        assert_eq!(res["sessAfterClear"], 0);
        Ok(())
    });

    suite.run("cookies_document_cookie_and_http_set_cookie_roundtrip", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Cookies</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // 1. document.cookie set, read, update, expire
            document.cookie = 'client_ck=v1; path=/';
            const afterSet = document.cookie;
            document.cookie = 'client_ck=v2; path=/';
            const afterUpdate = document.cookie;
            document.cookie = 'client_ck=; path=/; max-age=0';
            const afterExpire = document.cookie;

            // 2. HTTP Set-Cookie (regular + HttpOnly) & server echo
            await fetch('/api/set-cookie?name=srv_ck&value=alpha123');
            await fetch('/api/set-cookie?name=secret_ho&value=hidden456&httponly=1');
            const visibleInJs = document.cookie;
            const serverSeen = await (await fetch('/api/cookies')).json();

            return {
              afterSet,
              afterUpdate,
              afterExpire,
              visibleInJs,
              serverCookieHeader: serverSeen.cookie,
            };
            "#,
        )?;

        assert!(res["afterSet"].as_str().unwrap().contains("client_ck=v1"));
        assert!(res["afterUpdate"].as_str().unwrap().contains("client_ck=v2"));
        assert!(!res["afterExpire"].as_str().unwrap().contains("client_ck="));

        let visible = res["visibleInJs"].as_str().unwrap();
        assert!(
            visible.contains("srv_ck=alpha123"),
            "Expected srv_ck in document.cookie, got: {visible}"
        );
        assert!(
            !visible.contains("secret_ho"),
            "HttpOnly cookie must NOT leak to document.cookie, got: {visible}"
        );

        let srv_hdr = res["serverCookieHeader"].as_str().unwrap();
        assert!(
            srv_hdr.contains("srv_ck=alpha123") && srv_hdr.contains("secret_ho=hidden456"),
            "Expected both cookies echoed in Cookie request header, got: {srv_hdr}"
        );
        Ok(())
    });

    suite.run("indexeddb_object_store_index_put_get_and_query", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>IndexedDB</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const dbName = 'astralis_spec_idb_' + Date.now();
            const db = await new Promise((resolve, reject) => {
              const req = indexedDB.open(dbName, 1);
              req.onupgradeneeded = (ev) => {
                const d = ev.target.result;
                const store = d.createObjectStore('bookmarks', { keyPath: 'id' });
                store.createIndex('by_tag', 'tag', { unique: false });
              };
              req.onsuccess = () => resolve(req.result);
              req.onerror = () => reject(req.error || new Error('IDB open error'));
            });

            // Write records, overwrite via put, and verify add + delete in a readwrite transaction
            await new Promise((resolve, reject) => {
              const tx = db.transaction(['bookmarks'], 'readwrite');
              const store = tx.objectStore('bookmarks');
              store.put({ id: 1, title: 'Servo Engine', tag: 'engine' });
              store.put({ id: 2, title: 'Astralis Browser', tag: 'browser' });
              store.put({ id: 3, title: 'Old Title', tag: 'browser' });
              store.put({ id: 3, title: 'WPT Specs', tag: 'browser' });
              store.add({ id: 99, title: 'Temp', tag: 'temp' });
              store.delete(99);
              tx.oncomplete = () => resolve();
              tx.onerror = () => reject(tx.error || new Error('IDB write tx error'));
            });

            // Read by primary key, count, key-range cursor, and IDBIndex cursor in a readonly tx
            const queryRes = await new Promise((resolve, reject) => {
              const tx = db.transaction(['bookmarks'], 'readonly');
              const store = tx.objectStore('bookmarks');
              const idx = store.index('by_tag');
              const getReq = store.get(2);
              const countReq = store.count();
              const rangeCursorReq = store.openCursor(IDBKeyRange.bound(2, 3));
              const idxCursorReq = idx.openCursor();
              let byKey = null;
              let totalCount = 0;
              const rangeRecords = [];
              const idxRecords = [];

              getReq.onsuccess = () => { byKey = getReq.result; };
              countReq.onsuccess = () => { totalCount = countReq.result; };
              rangeCursorReq.onsuccess = (ev) => {
                const cursor = ev.target.result;
                if (cursor) {
                  rangeRecords.push(cursor.value);
                  cursor.continue();
                }
              };
              idxCursorReq.onsuccess = (ev) => {
                const cursor = ev.target.result;
                if (cursor) {
                  idxRecords.push(cursor.value);
                  cursor.continue();
                }
              };
              tx.oncomplete = () => resolve({
                byKey,
                totalCount,
                rangeRecords,
                idxRecords,
                hasIndex: store.indexNames.contains('by_tag'),
                indexMeta: {
                  name: idx.name,
                  keyPath: idx.keyPath,
                  unique: idx.unique,
                },
              });
              tx.onerror = () => reject(tx.error || new Error('IDB read tx error'));
            });

            db.close();

            // Reopen the same DB and verify record durability
            const persistedTitle = await new Promise((resolve, reject) => {
              const req = indexedDB.open(dbName, 1);
              req.onsuccess = () => {
                const d2 = req.result;
                const tx = d2.transaction(['bookmarks'], 'readonly');
                const g = tx.objectStore('bookmarks').get(3);
                g.onsuccess = () => {
                  const val = g.result ? g.result.title : null;
                  d2.close();
                  resolve(val);
                };
              };
              req.onerror = () => reject(req.error || new Error('IDB reopen error'));
            });

            return { ...queryRes, persistedTitle };
            "#,
        )?;

        assert_eq!(res["byKey"]["id"], 2);
        assert_eq!(res["byKey"]["title"], "Astralis Browser");
        assert_eq!(res["totalCount"], 3);
        assert_eq!(res["hasIndex"], true);
        assert_eq!(res["indexMeta"]["name"], "by_tag");
        assert_eq!(res["indexMeta"]["keyPath"], "tag");
        assert_eq!(res["indexMeta"]["unique"], false);
        let range_recs = res["rangeRecords"].as_array().expect("rangeRecords array");
        assert_eq!(range_recs.len(), 2);
        assert_eq!(range_recs[0]["title"], "Astralis Browser");
        assert_eq!(range_recs[1]["title"], "WPT Specs");
        let idx_recs = res["idxRecords"].as_array().expect("idxRecords array");
        assert_eq!(idx_recs.len(), 3);
        assert_eq!(res["persistedTitle"], "WPT Specs");
        Ok(())
    });

    suite.run("file_api_blob_file_filereader_and_object_url_fetch", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>FileAPI</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const blob = new Blob(['Hello ', 'Astralis Blob!'], { type: 'text/plain' });
            const file = new File(['file-payload-utf8-✓'], 'notes.txt', {
              type: 'text/plain',
              lastModified: 1700000000000,
            });

            const readViaReader = await new Promise((resolve, reject) => {
              const reader = new FileReader();
              reader.onload = () => resolve(reader.result);
              reader.onerror = () => reject(reader.error || new Error('FileReader failed'));
              reader.readAsText(file);
            });

            const blobUrl = URL.createObjectURL(blob);
            const fetchedText = await (await fetch(blobUrl)).text();
            URL.revokeObjectURL(blobUrl);

            return {
              blobSize: blob.size,
              blobType: blob.type,
              fileName: file.name,
              fileLastMod: file.lastModified,
              readViaReader,
              fetchedText,
              blobUrlPrefix: blobUrl.startsWith('blob:'),
            };
            "#,
        )?;

        assert_eq!(res["blobSize"], 20);
        assert_eq!(res["blobType"], "text/plain");
        assert_eq!(res["fileName"], "notes.txt");
        assert_eq!(res["fileLastMod"], 1700000000000_i64);
        assert_eq!(res["readViaReader"], "file-payload-utf8-✓");
        assert_eq!(res["fetchedText"], "Hello Astralis Blob!");
        assert_eq!(res["blobUrlPrefix"], true);
        Ok(())
    });

    suite.run("server_sent_events_stream_endpoint", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>SSE</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const resp = await fetch('/api/sse');
            const ct = resp.headers.get('content-type') || '';
            const body = await resp.text();
            return { status: resp.status, ct, body };
            "#,
        )?;

        assert_eq!(res["status"], 200);
        assert!(res["ct"].as_str().unwrap().contains("text/event-stream"));
        let body = res["body"].as_str().unwrap();
        assert!(body.contains("data: hello-sse-1"));
        assert!(body.contains("event: custom"));
        assert!(body.contains("data: hello-sse-2"));
        Ok(())
    });

    suite.finish();
}
