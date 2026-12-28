//! Web-Spec Conformance Suite 3: ECMAScript ES2023+, WHATWG URL, Encoding API,
//! Timers/Microtasks/rAF, WebAssembly, and Dedicated Web Workers.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};

#[test]
fn spec_ecmascript_platform_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("spec_ecmascript_platform");

    suite.run("ecmascript_es2023_builtins_and_structured_clone", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>ES2023+</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // Promise.allSettled & async/await
            const settled = await Promise.allSettled([
              Promise.resolve(42),
              Promise.reject(new Error('boom')),
            ]);

            // Proxy / Reflect
            const target = { count: 10 };
            const proxy = new Proxy(target, {
              get(t, prop, recv) {
                const v = Reflect.get(t, prop, recv);
                return typeof v === 'number' ? v * 2 : v;
              },
            });

            // BigInt
            const bigSum = (9007199254740993n + 10000000000000000n).toString();

            // Map / Set / WeakMap
            const map = new Map([['a', 1], ['b', 2]]);
            const set = new Set([1, 2, 2, 3]);
            const wmKey = { id: 1 };
            const wm = new WeakMap([[wmKey, 'secret']]);

            // ES2022/ES2023 Array.prototype.at, toSorted, Object.hasOwn
            const orig = [30, 10, 20];
            const sorted = orig.toSorted((a, b) => a - b);
            const lastItem = sorted.at(-1);
            const hasOwnTrue = Object.hasOwn({ x: 1 }, 'x');
            const hasOwnFalse = Object.hasOwn(Object.create({ inherited: 1 }), 'inherited');

            // structuredClone (deep clone + circular ref + Map/Set/TypedArray)
            const complex = {
              nested: { arr: new Uint8Array([7, 8, 9]) },
              map: new Map([['k', 'v']]),
            };
            complex.self = complex;
            const cloned = structuredClone(complex);
            cloned.nested.arr[0] = 99;
            const cloneIndependent = complex.nested.arr[0] === 7 && cloned.nested.arr[0] === 99;
            const cloneCircular = cloned.self === cloned;
            const cloneMapVal = cloned.map.get('k');

            // RegExp named capture groups
            const m = /(?<year>\d{4})-(?<month>\d{2})-(?<day>\d{2})/.exec('2026-12-28');

            return {
              settledStatuses: settled.map(s => s.status),
              settledVal: settled[0].value,
              proxyCount: proxy.count,
              bigSum,
              mapSize: map.size,
              setSize: set.size,
              wmVal: wm.get(wmKey),
              origUnchanged: orig[0] === 30,
              sorted,
              lastItem,
              hasOwnTrue,
              hasOwnFalse,
              cloneIndependent,
              cloneCircular,
              cloneMapVal,
              groups: m ? m.groups : null,
            };
            "#,
        )?;

        assert_eq!(
            res["settledStatuses"],
            serde_json::json!(["fulfilled", "rejected"])
        );
        assert_eq!(res["settledVal"], 42);
        assert_eq!(res["proxyCount"], 20);
        assert_eq!(res["bigSum"], "19007199254740993");
        assert_eq!(res["mapSize"], 2);
        assert_eq!(res["setSize"], 3);
        assert_eq!(res["wmVal"], "secret");
        assert_eq!(res["origUnchanged"], true);
        assert_eq!(res["sorted"], serde_json::json!([10, 20, 30]));
        assert_eq!(res["lastItem"], 30);
        assert_eq!(res["hasOwnTrue"], true);
        assert_eq!(res["hasOwnFalse"], false);
        assert_eq!(res["cloneIndependent"], true);
        assert_eq!(res["cloneCircular"], true);
        assert_eq!(res["cloneMapVal"], "v");
        assert_eq!(
            res["groups"],
            serde_json::json!({ "year": "2026", "month": "12", "day": "28" })
        );
        Ok(())
    });

    suite.run("whatwg_url_and_urlsearchparams", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>URL</body></html>")?;

        let res = harness.eval_json(
            &view,
            r#"
            const base = new URL('https://bücher.example:8443/dir/sub/page.html?a=1&b=2#frag');
            const resolved = new URL('../other/path with spaces?x=hello%20world', base);

            const params = new URLSearchParams('b=2&a=1&b=3');
            params.append('c', 'hello world');
            params.sort();

            return {
              baseHost: base.hostname,
              basePort: base.port,
              baseOrigin: base.origin,
              resolvedHref: resolved.href,
              resolvedPath: resolved.pathname,
              resolvedX: resolved.searchParams.get('x'),
              paramsStr: params.toString(),
              paramsAllB: params.getAll('b'),
              canParseValid: typeof URL.canParse === 'function' ? URL.canParse('https://example.com') : true,
              canParseInvalid: typeof URL.canParse === 'function' ? URL.canParse('not a url') : false,
            };
            "#,
        )?;

        // Punycode encoding of IDN hostname per WHATWG URL Standard
        assert_eq!(res["baseHost"], "xn--bcher-kva.example");
        assert_eq!(res["basePort"], "8443");
        assert_eq!(res["baseOrigin"], "https://xn--bcher-kva.example:8443");
        assert_eq!(res["resolvedPath"], "/dir/other/path%20with%20spaces");
        assert_eq!(res["resolvedX"], "hello world");
        assert_eq!(res["paramsStr"], "a=1&b=2&b=3&c=hello+world");
        assert_eq!(res["paramsAllB"], serde_json::json!(["2", "3"]));
        assert_eq!(res["canParseValid"], true);
        assert_eq!(res["canParseInvalid"], false);
        Ok(())
    });

    suite.run("encoding_api_textencoder_textdecoder_utf8_and_fatal", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Encoding</body></html>")?;

        let res = harness.eval_json(
            &view,
            r#"
            const enc = new TextEncoder();
            const sample = 'Astralis 🚀 café 日本語';
            const bytes = enc.encode(sample);
            const dec = new TextDecoder('utf-8');
            const roundtrip = dec.decode(bytes);

            // Replacement mode on invalid UTF-8 sequence (0xFF, 0xFE)
            const replaced = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array([0x41, 0xff, 0x42]));

            // Fatal mode MUST throw TypeError on invalid UTF-8
            let fatalThrewTypeError = false;
            try {
              new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array([0xc3, 0x28]));
            } catch (e) {
              fatalThrewTypeError = (e instanceof TypeError);
            }

            // encodeInto
            const target = new Uint8Array(5);
            const info = enc.encodeInto('abcdef', target);

            return {
              roundtrip,
              byteLen: bytes.length,
              replacedHasReplacementChar: replaced === 'A\uFFFDB',
              fatalThrewTypeError,
              encodeIntoRead: info.read,
              encodeIntoWritten: info.written,
            };
            "#,
        )?;

        assert_eq!(res["roundtrip"], "Astralis 🚀 café 日本語");
        assert!(res["byteLen"].as_u64().unwrap() > 20);
        assert_eq!(res["replacedHasReplacementChar"], true);
        assert_eq!(res["fatalThrewTypeError"], true);
        assert_eq!(res["encodeIntoRead"], 5);
        assert_eq!(res["encodeIntoWritten"], 5);
        Ok(())
    });

    suite.run("timers_microtask_ordering_and_raf", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Timers</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const order = [];
            const timerDone = new Promise((resolve) => {
              setTimeout(() => {
                order.push('timeout');
                resolve();
              }, 0);
            });
            queueMicrotask(() => order.push('microtask-1'));
            Promise.resolve().then(() => order.push('promise-then'));
            queueMicrotask(() => order.push('microtask-2'));
            order.push('sync');

            await timerDone;

            const rafTs = await new Promise((resolve) => {
              requestAnimationFrame((ts) => resolve(ts));
            });

            return { order, rafTs };
            "#,
        )?;

        assert_eq!(
            res["order"],
            serde_json::json!(["sync", "microtask-1", "promise-then", "microtask-2", "timeout"])
        );
        let raf_ts = res["rafTs"].as_f64().expect("rAF timestamp must be a number");
        assert!(raf_ts.is_finite() && raf_ts >= 0.0, "Invalid rAF timestamp: {raf_ts}");
        Ok(())
    });

    suite.run("webassembly_instantiate_add_and_linear_memory", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Wasm</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // Valid WebAssembly v1 module exporting:
            //   - func "add"(i32, i32) -> i32  (returns a + b)
            //   - func "store_load"(i32, i32) -> i32 (stores i32 at mem[addr] and loads it back)
            //   - memory "mem" (1 page = 64 KiB)
            const wasmBytes = new Uint8Array([
              // Magic + version 1
              0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
              // Type section: 1 type (i32, i32) -> i32
              0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
              // Function section: 2 funcs using type 0
              0x03, 0x03, 0x02, 0x00, 0x00,
              // Memory section: 1 memory, initial=1 page
              0x05, 0x03, 0x01, 0x00, 0x01,
              // Export section: "add" (func 0), "store_load" (func 1), "mem" (memory 0)
              0x07, 0x1a, 0x03,
                0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
                0x0a, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x5f, 0x6c, 0x6f, 0x61, 0x64, 0x00, 0x01,
                0x03, 0x6d, 0x65, 0x6d, 0x02, 0x00,
              // Code section: 2 bodies
              0x0a, 0x18, 0x02,
                // body 0: local.get 0, local.get 1, i32.add, end
                0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
                // body 1: local.get 0, local.get 1, i32.store(2,0), local.get 0, i32.load(2,0), end
                0x0e, 0x00, 0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00, 0x20, 0x00, 0x28, 0x02, 0x00, 0x0b,
            ]);

            const valid = WebAssembly.validate(wasmBytes);
            const { instance } = await WebAssembly.instantiate(wasmBytes);
            const sum = instance.exports.add(19, 23);
            const neg = instance.exports.add(-100, 45);
            const loaded = instance.exports.store_load(16, 0x12345678);
            const memView = new Int32Array(instance.exports.mem.buffer);
            const memWord = memView[4]; // byte offset 16 / 4

            return {
              valid,
              sum,
              neg,
              loaded,
              memWord,
              memByteLen: instance.exports.mem.buffer.byteLength,
            };
            "#,
        )?;

        assert_eq!(res["valid"], true);
        assert_eq!(res["sum"], 42);
        assert_eq!(res["neg"], -55);
        assert_eq!(res["loaded"], 0x12345678);
        assert_eq!(res["memWord"], 0x12345678);
        assert_eq!(res["memByteLen"], 65536);
        Ok(())
    });

    suite.run("dedicated_web_worker_blob_postmessage_roundtrip", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Worker</body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const workerSrc = `
              self.onmessage = (event) => {
                const msg = event.data;
                if (msg.type === 'compute') {
                  self.postMessage({ type: 'result', product: msg.a * msg.b, label: msg.label.toUpperCase() });
                } else if (msg.type === 'bytes') {
                  const view = new Uint8Array(msg.buf);
                  for (let i = 0; i < view.length; i++) view[i] ^= 0xff;
                  self.postMessage({ type: 'bytes-reply', buf: view.buffer }, [view.buffer]);
                }
              };
            `;
            const blob = new Blob([workerSrc], { type: 'application/javascript' });
            const workerUrl = URL.createObjectURL(blob);
            const worker = new Worker(workerUrl);

            try {
              const reply1 = await new Promise((resolve, reject) => {
                worker.onerror = (e) => reject(new Error(e.message || 'Worker error'));
                worker.onmessage = (e) => resolve(e.data);
                worker.postMessage({ type: 'compute', a: 6, b: 7, label: 'astralis' });
              });

              const buf = new Uint8Array([0x00, 0x0f, 0xf0, 0xff]).buffer;
              const reply2 = await new Promise((resolve, reject) => {
                worker.onerror = (e) => reject(new Error(e.message || 'Worker error'));
                worker.onmessage = (e) => resolve(Array.from(new Uint8Array(e.data.buf)));
                worker.postMessage({ type: 'bytes', buf }, [buf]);
              });

              return {
                reply1,
                reply2,
                transferredDetached: buf.byteLength === 0,
              };
            } finally {
              worker.terminate();
              URL.revokeObjectURL(workerUrl);
            }
            "#,
        )?;

        assert_eq!(res["reply1"]["type"], "result");
        assert_eq!(res["reply1"]["product"], 42);
        assert_eq!(res["reply1"]["label"], "ASTRALIS");
        assert_eq!(res["reply2"], serde_json::json!([255, 240, 15, 0]));
        assert_eq!(res["transferredDetached"], true);
        Ok(())
    });

    suite.finish();
}
