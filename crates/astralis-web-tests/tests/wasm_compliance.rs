//! WebAssembly Core MVP & Phase 5 Standardized Features Compliance Test Suite.
//!
//! Constructs real, minimal, spec-compliant `.wasm` binary modules directly in JavaScript
//! and executes/validates them in headless Servo (SpiderMonkey Wasm engine), covering:
//! - Core MVP: `validate`/`compile`/`instantiate`, `i32`/`i64`/`f32`/`f64` arithmetic & loops,
//!   linear `WebAssembly.Memory` (load/store/grow), `WebAssembly.Table` & `call_indirect`,
//!   `WebAssembly.Global`, JS imports/exports, and trap handling (`WebAssembly.RuntimeError`).
//! - All Phase 5 Standardized Features from `webassembly.org/features/`:
//!   1. JS BigInt <-> Wasm `i64` Integration
//!   2. Bulk Memory Operations (`memory.fill`, `memory.copy`)
//!   3. Multi-value Returns
//!   4. Import/Export of Mutable Globals
//!   5. Non-trapping Float-to-Int Conversions (`i32.trunc_sat_f64_s`, `i32.trunc_sat_f64_u`)
//!   6. Sign-Extension Operators (`i32.extend8_s`, `i32.extend16_s`, `i64.extend32_s`)
//!   7. Reference Types (`externref`, `funcref`, `ref.null`, `ref.is_null`, `table.grow`/`get`/`set`)
//!   8. Fixed-width 128-bit SIMD (`v128`, `v128.load`, `v128.store`, `i32x4.add`)
//!   9. Extended Constant Expressions (`i32.add`/`i32.mul` in global initializer)
//!  10. Tail Calls (`return_call` with deep recursion)
//!  11. Multiple Memories (2 isolated linear memories in one module)
//!  12. Exception Handling with `exnref` (`WebAssembly.Tag`, `try_table`, `catch`/`catch_ref`, `throw`)
//!  13. Typed Function References (`call_ref`, `(ref $t)`) & Garbage Collection (`struct.new`/`get`/`set`, `array.new`/`get`/`len`)
//!  14. Memory64 (`i64` linear memory indexing)
//!  15. Relaxed SIMD (`f32x4.relaxed_madd`)
//!  16. JS String Builtins (`wasm:js-string` `length` & `concat` with `{ builtins: ['js-string'] }`)
//!
//! Prints a complete feature-support compliance matrix and strictly asserts every Core MVP
//! and SpiderMonkey-standardized Phase 5 feature.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner, assert_approx_eq};

/// Shared, spec-exact WebAssembly binary encoder injected into the test page.
const WASM_ENCODER_HTML: &str = r#"<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Astralis WebAssembly Compliance</title></head>
<body>
<script>
const T = {
  i32: 0x7f,
  i64: 0x7e,
  f32: 0x7d,
  f64: 0x7c,
  v128: 0x7b,
  funcref: 0x70,
  externref: 0x6f,
  exnref: 0x69,
  void: 0x40,
};

function uleb(v) {
  let n = BigInt(v);
  if (n < 0n) throw new Error('uleb requires non-negative value');
  const out = [];
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) b |= 0x80;
    out.push(b);
  } while (n !== 0n);
  return out;
}

function sleb(v) {
  let n = BigInt(v);
  const out = [];
  while (true) {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    const done = (n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function f32bytes(v) {
  const b = new ArrayBuffer(4);
  new DataView(b).setFloat32(0, v, true);
  return Array.from(new Uint8Array(b));
}

function f64bytes(v) {
  const b = new ArrayBuffer(8);
  new DataView(b).setFloat64(0, v, true);
  return Array.from(new Uint8Array(b));
}

function str(s) {
  const bytes = Array.from(new TextEncoder().encode(s));
  return [...uleb(bytes.length), ...bytes];
}

function vec(items) {
  const flat = [];
  for (const it of items) {
    if (Array.isArray(it)) flat.push(...it);
    else flat.push(it);
  }
  return [...uleb(items.length), ...flat];
}

function sec(id, payload) {
  return [id, ...uleb(payload.length), ...payload];
}

function funcType(params, results) {
  return [0x60, ...vec(params), ...vec(results)];
}

function body(locals, instrs) {
  const content = [...vec(locals), ...instrs, 0x0b];
  return [...uleb(content.length), ...content];
}

function buildModule(sections) {
  const bytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) bytes.push(...s);
  return new Uint8Array(bytes);
}

window.W = { T, uleb, sleb, f32bytes, f64bytes, str, vec, sec, funcType, body, buildModule };
</script>
</body>
</html>"#;

#[test]
fn wasm_compliance_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("wasm_compliance");

    // -------------------------------------------------------------------------
    // 1. Core MVP Compliance
    // -------------------------------------------------------------------------

    suite.run("wasm_core_mvp_validate_compile_arithmetic_control_flow", || {
        let view = harness.load_html(WASM_ENCODER_HTML)?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const { T, uleb, sleb, str, vec, sec, funcType, body, buildModule } = window.W;

            // Invalid modules must fail WebAssembly.validate and reject compile with CompileError
            const badMagic = new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
            const badMagicValid = WebAssembly.validate(badMagic);
            let badCompileErr = false;
            try {
              await WebAssembly.compile(badMagic);
            } catch (e) {
              badCompileErr = e instanceof WebAssembly.CompileError;
            }

            // Valid MVP module:
            //   0: i32_ops(a, b) -> (a * b) + (a - b)
            //   1: f32_hyp(a, b) -> sqrt(a*a + b*b)
            //   2: f64_div(a, b) -> a / b
            //   3: fact(n) -> n! (iterative loop + br_if)
            const bytes = buildModule([
              sec(1, vec([
                funcType([T.i32, T.i32], [T.i32]), // type 0
                funcType([T.f32, T.f32], [T.f32]), // type 1
                funcType([T.f64, T.f64], [T.f64]), // type 2
                funcType([T.i32], [T.i32]),        // type 3
              ])),
              sec(3, vec([0, 1, 2, 3])),
              sec(7, vec([
                [...str('i32_ops'), 0x00, 0],
                [...str('f32_hyp'), 0x00, 1],
                [...str('f64_div'), 0x00, 2],
                [...str('fact'),    0x00, 3],
              ])),
              sec(10, vec([
                // i32_ops(a, b): (a * b) + (a - b)
                body([], [
                  0x20, 0, 0x20, 1, 0x6c, // local.get 0, local.get 1, i32.mul
                  0x20, 0, 0x20, 1, 0x6b, // local.get 0, local.get 1, i32.sub
                  0x6a,                   // i32.add
                ]),
                // f32_hyp(a, b): sqrt(a*a + b*b)
                body([], [
                  0x20, 0, 0x20, 0, 0x94, // f32.mul
                  0x20, 1, 0x20, 1, 0x94, // f32.mul
                  0x92,                   // f32.add
                  0x91,                   // f32.sqrt
                ]),
                // f64_div(a, b): a / b
                body([], [0x20, 0, 0x20, 1, 0xa3]),
                // fact(n): acc=1; while (n > 1) { acc *= n; n -= 1; } return acc;
                body([[1, T.i32]], [
                  0x41, 1, 0x21, 1, // acc = 1 (local 1)
                  0x02, T.void,     // block $done
                    0x03, T.void,   // loop $again
                      0x20, 0, 0x41, 1, 0x4c, // n <= 1 (i32.le_s)
                      0x0d, 1,                // br_if $done
                      0x20, 1, 0x20, 0, 0x6c, 0x21, 1, // acc *= n
                      0x20, 0, 0x41, 1, 0x6b, 0x21, 0, // n -= 1
                      0x0c, 0,                // br $again
                    0x0b,
                  0x0b,
                  0x20, 1, // return acc
                ]),
              ])),
            ]);

            const valid = WebAssembly.validate(bytes);
            const compiled = await WebAssembly.compile(bytes);
            const exportNames = WebAssembly.Module.exports(compiled).map((e) => e.name);
            const { instance } = await WebAssembly.instantiate(bytes);

            return {
              badMagicValid,
              badCompileErr,
              valid,
              exportNames,
              i32Res: instance.exports.i32_ops(7, 4),   // 28 + 3 = 31
              f32Res: instance.exports.f32_hyp(3, 4),   // 5.0
              f64Res: instance.exports.f64_div(355, 113),
              fact6: instance.exports.fact(6),          // 720
              fact10: instance.exports.fact(10),        // 3628800
            };
            "#,
        )?;

        assert_eq!(res["badMagicValid"], false);
        assert_eq!(res["badCompileErr"], true);
        assert_eq!(res["valid"], true);
        assert_eq!(
            res["exportNames"],
            serde_json::json!(["i32_ops", "f32_hyp", "f64_div", "fact"])
        );
        assert_eq!(res["i32Res"], 31);
        assert_approx_eq(res["f32Res"].as_f64().unwrap(), 5.0, 1e-5, "f32_hyp(3, 4)")?;
        assert_approx_eq(res["f64Res"].as_f64().unwrap(), 355.0 / 113.0, 1e-12, "f64_div")?;
        assert_eq!(res["fact6"], 720);
        assert_eq!(res["fact10"], 3_628_800);
        Ok(())
    });

    suite.run("wasm_core_mvp_memory_table_call_indirect_globals_imports_and_traps", || {
        let view = harness.load_html(WASM_ENCODER_HTML)?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const { T, uleb, sleb, str, vec, sec, funcType, body, buildModule } = window.W;

            // Module importing:
            //   env.js_mul(i32, i32) -> i32  (func 0)
            //   env.mem (1..4 pages)         (mem 0)
            //   env.base (immutable i32)     (global 0)
            // Defining:
            //   table 0: 2 funcrefs [add_fn=func 1, sub_fn=func 2]
            //   func 1: add_fn(a, b) -> a + b
            //   func 2: sub_fn(a, b) -> a - b
            //   func 3: dispatch(idx, a, b) -> call_indirect(type 0, table 0)
            //   func 4: call_host(x) -> js_mul(x, global.get 0)
            //   func 5: mem_rw(addr, val) -> store val, load back
            //   func 6: trap_unreachable()
            //   func 7: trap_div0(a, b) -> a / b
            //   func 8: trap_oob(addr) -> i32.load(addr)
            const bytes = buildModule([
              sec(1, vec([
                funcType([T.i32, T.i32], [T.i32]),        // type 0
                funcType([T.i32, T.i32, T.i32], [T.i32]), // type 1
                funcType([T.i32], [T.i32]),               // type 2
                funcType([], []),                         // type 3
              ])),
              sec(2, vec([
                [...str('env'), ...str('js_mul'), 0x00, 0],            // func import type 0
                [...str('env'), ...str('mem'),    0x02, 0x01, 1, 4],   // memory import min=1 max=4
                [...str('env'), ...str('base'),   0x03, T.i32, 0x00],  // immutable i32 global
              ])),
              sec(3, vec([0, 0, 1, 2, 0, 3, 0, 2])), // funcs 1..8
              sec(4, vec([
                [T.funcref, 0x00, 2], // table 0: funcref, initial=2
              ])),
              sec(7, vec([
                [...str('dispatch'),         0x00, 3],
                [...str('call_host'),        0x00, 4],
                [...str('mem_rw'),           0x00, 5],
                [...str('trap_unreachable'), 0x00, 6],
                [...str('trap_div0'),        0x00, 7],
                [...str('trap_oob'),         0x00, 8],
                [...str('tbl'),              0x01, 0],
              ])),
              // Element section: active segment on table 0 at offset 0 -> [func 1, func 2]
              sec(9, vec([
                [0x00, 0x41, 0x00, 0x0b, ...vec([1, 2])],
              ])),
              sec(10, vec([
                // func 1: add_fn
                body([], [0x20, 0, 0x20, 1, 0x6a]),
                // func 2: sub_fn
                body([], [0x20, 0, 0x20, 1, 0x6b]),
                // func 3: dispatch(idx, a, b)
                body([], [0x20, 1, 0x20, 2, 0x20, 0, 0x11, 0, 0]),
                // func 4: call_host(x) -> js_mul(x, base)
                body([], [0x20, 0, 0x23, 0, 0x10, 0]),
                // func 5: mem_rw(addr, val)
                body([], [0x20, 0, 0x20, 1, 0x36, 0x02, 0x00, 0x20, 0, 0x28, 0x02, 0x00]),
                // func 6: unreachable
                body([], [0x00]),
                // func 7: i32.div_s
                body([], [0x20, 0, 0x20, 1, 0x6d]),
                // func 8: i32.load
                body([], [0x20, 0, 0x28, 0x02, 0x00]),
              ])),
            ]);

            const mem = new WebAssembly.Memory({ initial: 1, maximum: 4 });
            const base = new WebAssembly.Global({ value: 'i32', mutable: false }, 7);
            const imports = {
              env: {
                js_mul: (a, b) => a * b,
                mem,
                base,
              },
            };

            const { instance } = await WebAssembly.instantiate(bytes, imports);
            const indAdd = instance.exports.dispatch(0, 10, 3); // 13
            const indSub = instance.exports.dispatch(1, 10, 3); // 7
            const hostVal = instance.exports.call_host(6);      // 42
            const rwVal = instance.exports.mem_rw(64, 0x13572468);
            const jsViewVal = new Int32Array(mem.buffer)[16];   // offset 64 / 4
            const prevPages = mem.grow(1);                      // 1 -> 2 pages
            const grownBytes = mem.buffer.byteLength;

            const expectTrap = (fn) => {
              try {
                fn();
                return false;
              } catch (e) {
                return e instanceof WebAssembly.RuntimeError;
              }
            };

            return {
              indAdd,
              indSub,
              hostVal,
              rwVal,
              jsViewVal,
              prevPages,
              grownBytes,
              tableLen: instance.exports.tbl.length,
              trapUnreachable: expectTrap(() => instance.exports.trap_unreachable()),
              trapDiv0: expectTrap(() => instance.exports.trap_div0(10, 0)),
              trapOob: expectTrap(() => instance.exports.trap_oob(200000)),
              trapBadTableIdx: expectTrap(() => instance.exports.dispatch(5, 1, 2)),
            };
            "#,
        )?;

        assert_eq!(res["indAdd"], 13);
        assert_eq!(res["indSub"], 7);
        assert_eq!(res["hostVal"], 42);
        assert_eq!(res["rwVal"], 0x13572468);
        assert_eq!(res["jsViewVal"], 0x13572468);
        assert_eq!(res["prevPages"], 1);
        assert_eq!(res["grownBytes"], 131_072);
        assert_eq!(res["tableLen"], 2);
        assert_eq!(res["trapUnreachable"], true);
        assert_eq!(res["trapDiv0"], true);
        assert_eq!(res["trapOob"], true);
        assert_eq!(res["trapBadTableIdx"], true);
        Ok(())
    });

    // -------------------------------------------------------------------------
    // 2. Phase 5 Standardized Features Compliance Matrix (webassembly.org/features/)
    // -------------------------------------------------------------------------

    suite.run("wasm_phase5_standardized_features_full_compliance_matrix", || {
        let view = harness.load_html(WASM_ENCODER_HTML)?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const { T, uleb, sleb, str, vec, sec, funcType, body, buildModule } = window.W;
            const results = {};

            async function probe(name, fn) {
              try {
                const detail = await fn();
                results[name] = { supported: true, ok: true, detail };
              } catch (e) {
                const msg = (e && e.message) ? `${e.name || 'Error'}: ${e.message}` : String(e);
                results[name] = { supported: false, ok: false, error: msg };
              }
            }

            // 1. JS BigInt <-> Wasm i64 Integration
            await probe('js_bigint_i64', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i64, T.i64], [T.i64])])),
                sec(3, vec([0])),
                sec(7, vec([[...str('add64'), 0x00, 0]])),
                sec(10, vec([body([], [0x20, 0, 0x20, 1, 0x7c])])), // i64.add
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const a = (1n << 50n) + 7n;
              const b = (1n << 50n) + 35n;
              const out = instance.exports.add64(a, b);
              const g64 = new WebAssembly.Global({ value: 'i64', mutable: true }, 9007199254740993n);
              if (typeof out !== 'bigint' || out !== ((1n << 51n) + 42n) || g64.value !== 9007199254740993n) {
                throw new Error(`unexpected i64 result: ${out}`);
              }
              return out.toString();
            });

            // 2. Bulk Memory Operations (memory.fill, memory.copy)
            await probe('bulk_memory', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i32, T.i32, T.i32], [])])),
                sec(3, vec([0, 0])),
                sec(5, vec([[0x00, 1]])),
                sec(7, vec([
                  [...str('fill'), 0x00, 0],
                  [...str('copy'), 0x00, 1],
                  [...str('mem'),  0x02, 0],
                ])),
                sec(10, vec([
                  // memory.fill(d, val, n) -> 0xfc 0x0b 0x00
                  body([], [0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 0x0b, 0x00]),
                  // memory.copy(d, s, n) -> 0xfc 0x0a 0x00 0x00
                  body([], [0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 0x0a, 0x00, 0x00]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              instance.exports.fill(0, 0xab, 16);
              instance.exports.copy(32, 0, 16);
              const u8 = new Uint8Array(instance.exports.mem.buffer);
              for (let i = 0; i < 16; i++) {
                if (u8[i] !== 0xab || u8[32 + i] !== 0xab) throw new Error(`mismatch at ${i}`);
              }
              return 'fill+copy 16B verified';
            });

            // 3. Multi-value Returns (function + block)
            await probe('multi_value', async () => {
              const bytes = buildModule([
                sec(1, vec([
                  funcType([T.i32, T.i32], [T.i32, T.i32]), // type 0
                  funcType([], [T.i32, T.i32]),             // type 1 (for block)
                  funcType([], [T.i32]),                    // type 2
                ])),
                sec(3, vec([0, 2])),
                sec(7, vec([
                  [...str('swap'),      0x00, 0],
                  [...str('block_sum'), 0x00, 1],
                ])),
                sec(10, vec([
                  body([], [0x20, 1, 0x20, 0]),
                  // block (type 1: () -> (i32, i32)) { 19, 23 } i32.add -> 42
                  body([], [0x02, 0x01, 0x41, ...sleb(19), 0x41, ...sleb(23), 0x0b, 0x6a]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const swapped = instance.exports.swap(10, 20);
              const bsum = instance.exports.block_sum();
              if (!Array.isArray(swapped) || swapped[0] !== 20 || swapped[1] !== 10 || bsum !== 42) {
                throw new Error(`unexpected multi-value: ${JSON.stringify(swapped)}, ${bsum}`);
              }
              return `swap=[${swapped}], block_sum=${bsum}`;
            });

            // 4. Import/Export of Mutable Globals
            await probe('mutable_globals', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i32], [T.i32])])),
                sec(2, vec([[...str('env'), ...str('g_in'), 0x03, T.i32, 0x01]])), // mut i32
                sec(3, vec([0])),
                sec(6, vec([[T.i32, 0x01, 0x41, ...sleb(100), 0x0b]])), // internal mut i32 global = 100
                sec(7, vec([
                  [...str('inc_in'), 0x00, 0],
                  [...str('g_out'),  0x03, 1],
                ])),
                sec(10, vec([
                  body([], [0x23, 0, 0x20, 0, 0x6a, 0x24, 0, 0x23, 0]),
                ])),
              ]);
              const gIn = new WebAssembly.Global({ value: 'i32', mutable: true }, 10);
              const { instance } = await WebAssembly.instantiate(bytes, { env: { g_in: gIn } });
              const r1 = instance.exports.inc_in(5);
              gIn.value = 50;
              const r2 = instance.exports.inc_in(7);
              const gOut = instance.exports.g_out;
              const initialOut = gOut.value;
              gOut.value = 250;
              if (r1 !== 15 || r2 !== 57 || gIn.value !== 57 || initialOut !== 100 || gOut.value !== 250) {
                throw new Error(`mut global mismatch: r1=${r1}, r2=${r2}, out=${gOut.value}`);
              }
              return `gIn=${gIn.value}, gOut=${gOut.value}`;
            });

            // 5. Non-trapping Float-to-Int Conversions (i32.trunc_sat_f64_s / u)
            await probe('nontrapping_f2i', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.f64], [T.i32])])),
                sec(3, vec([0, 0])),
                sec(7, vec([
                  [...str('sat_s'), 0x00, 0],
                  [...str('sat_u'), 0x00, 1],
                ])),
                sec(10, vec([
                  body([], [0x20, 0, 0xfc, 0x02]), // i32.trunc_sat_f64_s
                  body([], [0x20, 0, 0xfc, 0x03]), // i32.trunc_sat_f64_u
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const nanS = instance.exports.sat_s(NaN);
              const posInfS = instance.exports.sat_s(Infinity);
              const negInfS = instance.exports.sat_s(-Infinity);
              const negU = instance.exports.sat_u(-42.5);
              if (nanS !== 0 || posInfS !== 2147483647 || negInfS !== -2147483648 || negU !== 0) {
                throw new Error(`unexpected sat values: ${nanS}, ${posInfS}, ${negInfS}, ${negU}`);
              }
              return `NaN->${nanS}, +Inf->${posInfS}, -Inf->${negInfS}`;
            });

            // 6. Sign-Extension Operators (i32.extend8_s, i32.extend16_s, i64.extend32_s)
            await probe('sign_extension', async () => {
              const bytes = buildModule([
                sec(1, vec([
                  funcType([T.i32], [T.i32]),
                  funcType([T.i64], [T.i64]),
                ])),
                sec(3, vec([0, 0, 1])),
                sec(7, vec([
                  [...str('ext8'),  0x00, 0],
                  [...str('ext16'), 0x00, 1],
                  [...str('ext32'), 0x00, 2],
                ])),
                sec(10, vec([
                  body([], [0x20, 0, 0xc0]), // i32.extend8_s
                  body([], [0x20, 0, 0xc1]), // i32.extend16_s
                  body([], [0x20, 0, 0xc4]), // i64.extend32_s
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const e8 = instance.exports.ext8(0x80);
              const e16 = instance.exports.ext16(0x8000);
              const e32 = instance.exports.ext32(0x80000000n);
              if (e8 !== -128 || e16 !== -32768 || e32 !== -2147483648n) {
                throw new Error(`unexpected sign-ext: ${e8}, ${e16}, ${e32}`);
              }
              return `ext8=${e8}, ext16=${e16}, ext32=${e32}`;
            });

            // 7. Reference Types (externref, ref.null, ref.is_null, table.grow/get/set)
            await probe('reference_types', async () => {
              const bytes = buildModule([
                sec(1, vec([
                  funcType([T.externref], [T.i32]),        // is_null
                  funcType([T.externref, T.i32], [T.i32]), // grow_with_val
                  funcType([T.i32], [T.externref]),        // get_at
                  funcType([], [T.externref]),             // make_null
                ])),
                sec(3, vec([0, 1, 2, 3])),
                sec(4, vec([[T.externref, 0x00, 0]])), // table 0: externref, initial=0
                sec(7, vec([
                  [...str('is_null'),   0x00, 0],
                  [...str('grow_with'), 0x00, 1],
                  [...str('get_at'),    0x00, 2],
                  [...str('make_null'), 0x00, 3],
                ])),
                sec(10, vec([
                  body([], [0x20, 0, 0xd1]),                   // ref.is_null
                  body([], [0x20, 0, 0x20, 1, 0xfc, 0x0f, 0]), // table.grow 0
                  body([], [0x20, 0, 0x25, 0]),                // table.get 0
                  body([], [0xd0, T.externref]),               // ref.null extern
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const obj = { engine: 'Astralis', id: 77 };
              const nullCheck1 = instance.exports.is_null(null);
              const nullCheck2 = instance.exports.is_null(obj);
              const prevLen = instance.exports.grow_with(obj, 3);
              const fetched = instance.exports.get_at(2);
              const madeNull = instance.exports.make_null();
              if (nullCheck1 !== 1 || nullCheck2 !== 0 || prevLen !== 0 || fetched !== obj || madeNull !== null) {
                throw new Error('reference types identity/table.grow check failed');
              }
              return 'externref identity + table.grow verified';
            });

            // 8. Fixed-width 128-bit SIMD (v128, v128.load, v128.store, i32x4.add)
            await probe('simd_128', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i32, T.i32, T.i32], [])])),
                sec(3, vec([0])),
                sec(5, vec([[0x00, 1]])),
                sec(7, vec([
                  [...str('add_v4'), 0x00, 0],
                  [...str('mem'),    0x02, 0],
                ])),
                sec(10, vec([
                  body([], [
                    0x20, 2,                         // dst ptr
                    0x20, 0, 0xfd, 0x00, 0x02, 0x00, // v128.load (ptrA)
                    0x20, 1, 0xfd, 0x00, 0x02, 0x00, // v128.load (ptrB)
                    0xfd, ...uleb(174),              // i32x4.add (0xfd 174 = 0xfd 0xae 0x01)
                    0xfd, 0x0b, 0x02, 0x00,          // v128.store (dst)
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const i32 = new Int32Array(instance.exports.mem.buffer);
              i32.set([1, 2, 3, 4], 0);
              i32.set([10, 20, 30, 40], 4);
              instance.exports.add_v4(0, 16, 32);
              const out = Array.from(i32.slice(8, 12));
              if (JSON.stringify(out) !== '[11,22,33,44]') {
                throw new Error(`unexpected SIMD i32x4.add: ${JSON.stringify(out)}`);
              }
              return `i32x4.add=[${out}]`;
            });

            // 9. Extended Constant Expressions (i32.add / i32.mul in global initializer)
            await probe('extended_const', async () => {
              const bytes = buildModule([
                sec(6, vec([
                  // immutable i32 global = (6 * 5) + 12 = 42
                  [T.i32, 0x00, 0x41, ...sleb(6), 0x41, ...sleb(5), 0x6c, 0x41, ...sleb(12), 0x6a, 0x0b],
                ])),
                sec(7, vec([[...str('ans'), 0x03, 0]])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              if (instance.exports.ans.value !== 42) {
                throw new Error(`expected 42, got ${instance.exports.ans.value}`);
              }
              return `global=42`;
            });

            // 10. Tail Calls (return_call with 50,000 deep recursive steps)
            await probe('tail_call', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i32, T.i32], [T.i32])])),
                sec(3, vec([0])),
                sec(7, vec([[...str('sum_tail'), 0x00, 0]])),
                sec(10, vec([
                  body([], [
                    0x20, 0, 0x45,           // local.get 0, i32.eqz
                    0x04, T.void,            // if
                      0x20, 1, 0x0f,         //   return acc
                    0x0b,                    // end
                    0x20, 0, 0x41, 1, 0x6b,  // n - 1
                    0x20, 1, 0x20, 0, 0x6a,  // acc + n
                    0x12, 0,                 // return_call 0
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const total = instance.exports.sum_tail(50000, 0);
              if (total !== 1250025000) {
                throw new Error(`expected 1250025000, got ${total}`);
              }
              return `sum_tail(50000)=${total}`;
            });

            // 11. Multiple Memories (2 independent linear memories in one module)
            await probe('multi_memory', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i32, T.i32], [T.i32])])),
                sec(3, vec([0])),
                sec(5, vec([
                  [0x00, 1], // mem 0
                  [0x00, 1], // mem 1
                ])),
                sec(7, vec([
                  [...str('write_both'), 0x00, 0],
                  [...str('mem0'),       0x02, 0],
                  [...str('mem1'),       0x02, 1],
                ])),
                sec(10, vec([
                  // store a into mem0[0], store b into mem1[0], return mem0[0] + mem1[0]
                  body([], [
                    0x41, 0, 0x20, 0, 0x36, 0x02, 0x00,       // mem0 i32.store
                    0x41, 0, 0x20, 1, 0x36, 0x42, 0x01, 0x00, // mem1 i32.store (0x40 | align=2, memidx=1, off=0)
                    0x41, 0, 0x28, 0x02, 0x00,                // mem0 i32.load
                    0x41, 0, 0x28, 0x42, 0x01, 0x00,          // mem1 i32.load
                    0x6a,                                     // i32.add
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const sum = instance.exports.write_both(111, 222);
              const v0 = new Int32Array(instance.exports.mem0.buffer)[0];
              const v1 = new Int32Array(instance.exports.mem1.buffer)[0];
              if (sum !== 333 || v0 !== 111 || v1 !== 222) {
                throw new Error(`multi-memory mismatch: sum=${sum}, v0=${v0}, v1=${v1}`);
              }
              return `mem0=${v0}, mem1=${v1}`;
            });

            // 12. Exception Handling with exnref (WebAssembly.Tag, try_table, catch, catch_ref, throw)
            await probe('exception_handling_exnref', async () => {
              const jsTag = new WebAssembly.Tag({ parameters: ['i32'] });
              const jsExn = new WebAssembly.Exception(jsTag, [77]);
              if (!jsExn.is(jsTag) || jsExn.getArg(jsTag, 0) !== 77) {
                throw new Error('JS WebAssembly.Tag/Exception API check failed');
              }

              // Section order: Type(1) -> Function(3) -> Tag(13) -> Export(7) -> Code(10)
              const bytes = buildModule([
                sec(1, vec([
                  funcType([T.i32], []),           // type 0: tag signature
                  funcType([T.i32], [T.i32]),      // type 1: func signature
                  funcType([], [T.i32, T.exnref]), // type 2: catch_ref blocktype
                ])),
                sec(3, vec([1, 1])),
                sec(13, vec([[0x00, 0]])), // tag 0 with type 0
                sec(7, vec([
                  [...str('catch_val'), 0x00, 0],
                  [...str('catch_ref'), 0x00, 1],
                  [...str('tag'),       0x04, 0],
                ])),
                sec(10, vec([
                  // func 0: try_table (catch tag 0 -> $caught), throws local 0, adds 100
                  body([], [
                    0x02, T.i32,                     // block $caught (result i32)
                      0x1f, T.i32, 0x01, 0x00, 0, 0, // try_table (result i32) (catch tag=0 label=0)
                        0x20, 0, 0x08, 0,            //   local.get 0; throw 0
                        0x41, 0,                     //   i32.const 0
                      0x0b,                          // end try_table
                      0x0f,                          // return
                    0x0b,                            // end block
                    0x41, ...sleb(100), 0x6a,        // + 100
                  ]),
                  // func 1: try_table (catch_ref tag 0 -> block type 2: (i32, exnref)), drop exnref, add 200
                  body([], [
                    0x02, 0x02,                      // block $caught (type 2 -> i32, exnref)
                      0x1f, T.i32, 0x01, 0x01, 0, 0, // try_table (result i32) (catch_ref tag=0 label=0)
                        0x20, 0, 0x08, 0,            //   local.get 0; throw 0
                        0x41, 0,                     //   i32.const 0
                      0x0b,
                      0x0f,
                    0x0b,
                    0x1a,                            // drop exnref
                    0x41, ...sleb(200), 0x6a,        // + 200
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const r1 = instance.exports.catch_val(42);
              const r2 = instance.exports.catch_ref(5);
              if (r1 !== 142 || r2 !== 205) {
                throw new Error(`unexpected try_table results: r1=${r1}, r2=${r2}`);
              }
              return `catch=${r1}, catch_ref=${r2}`;
            });

            // 13. Typed Function References (call_ref) & Garbage Collection (struct.new, array.new)
            await probe('gc_and_typed_funcrefs', async () => {
              const bytes = buildModule([
                sec(1, vec([
                  [0x5f, 0x02, T.i32, 0x00, T.i32, 0x01],        // type 0: (struct (field i32) (field (mut i32)))
                  [0x5e, T.i32, 0x01],                           // type 1: (array (mut i32))
                  funcType([T.i32, T.i32], [T.i32]),             // type 2: (i32, i32) -> i32
                  funcType([], [T.i32]),                         // type 3: () -> i32
                ])),
                sec(3, vec([2, 2, 2, 3])), // func 0=struct_op, 1=array_op, 2=add_cb, 3=call_ref_op
                sec(7, vec([
                  [...str('struct_op'),   0x00, 0],
                  [...str('array_op'),    0x00, 1],
                  [...str('call_ref_op'), 0x00, 3],
                ])),
                // Declarative element segment declaring func 2 for ref.func
                sec(9, vec([
                  [0x03, 0x00, ...vec([2])],
                ])),
                sec(10, vec([
                  // func 0: struct_op(a, b) -> struct.new(a, b), set field 1 = b*2, return f0 + f1
                  body([[1, 0x63, 0x00]], [
                    0x20, 0, 0x20, 1, 0xfb, 0x00, 0, 0x22, 2, // local.tee 2 = struct.new 0 (a, b)
                    0x20, 1, 0x41, 2, 0x6c, 0xfb, 0x05, 0, 1, // struct.set 0 1 (s, b*2)
                    0x20, 2, 0xfb, 0x02, 0, 0,                // struct.get 0 0
                    0x20, 2, 0xfb, 0x02, 0, 1,                // struct.get 0 1
                    0x6a,                                     // i32.add
                  ]),
                  // func 1: array_op(init, len) -> array.new(init, len), set [1]=99, return arr[1] + array.len
                  body([[1, 0x63, 0x01]], [
                    0x20, 0, 0x20, 1, 0xfb, 0x06, 1, 0x22, 2, // local.tee 2 = array.new 1 (init, len)
                    0x41, 1, 0x41, ...sleb(99), 0xfb, 0x0e, 1, // array.set 1 (arr, 1, 99)
                    0x20, 2, 0x41, 1, 0xfb, 0x0b, 1,          // array.get 1 (arr, 1)
                    0x20, 2, 0xfb, 0x0f,                      // array.len
                    0x6a,                                     // i32.add
                  ]),
                  // func 2: add_cb(x, y) -> x + y
                  body([], [0x20, 0, 0x20, 1, 0x6a]),
                  // func 3: call_ref_op() -> call_ref(17, 25, ref.func 2) = 42
                  body([], [
                    0x41, ...sleb(17),
                    0x41, ...sleb(25),
                    0xd2, 2,    // ref.func 2 (non-null typed (ref 2))
                    0x14, 2,    // call_ref 2
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const sRes = instance.exports.struct_op(10, 16); // 10 + 32 = 42
              const aRes = instance.exports.array_op(5, 6);    // 99 + 6 = 105
              const cRes = instance.exports.call_ref_op();     // 42
              if (sRes !== 42 || aRes !== 105 || cRes !== 42) {
                throw new Error(`GC/call_ref mismatch: s=${sRes}, a=${aRes}, c=${cRes}`);
              }
              return `struct=${sRes}, array=${aRes}, call_ref=${cRes}`;
            });

            // 14. Memory64 (i64 linear memory index)
            await probe('memory64', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.i64, T.i32], [T.i32])])),
                sec(3, vec([0])),
                sec(5, vec([[0x04, 1]])), // flags=0x04 -> memory64, initial=1 page
                sec(7, vec([
                  [...str('rw64'), 0x00, 0],
                  [...str('mem'),  0x02, 0],
                ])),
                sec(10, vec([
                  body([], [
                    0x20, 0, 0x20, 1, 0x36, 0x02, 0x00,
                    0x20, 0, 0x28, 0x02, 0x00,
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const out = instance.exports.rw64(128n, 0x24681357);
              const jsMem64 = new WebAssembly.Memory({ initial: 1n, address: 'i64' });
              if (out !== 0x24681357 || jsMem64.buffer.byteLength !== 65536) {
                throw new Error(`memory64 mismatch: ${out}`);
              }
              return `rw64(128n)=0x${out.toString(16)}`;
            });

            // 15. Relaxed SIMD (f32x4.relaxed_madd)
            await probe('relaxed_simd', async () => {
              const bytes = buildModule([
                sec(1, vec([funcType([T.f32, T.f32, T.f32], [T.f32])])),
                sec(3, vec([0])),
                sec(7, vec([[...str('madd'), 0x00, 0]])),
                sec(10, vec([
                  body([], [
                    0x20, 0, 0xfd, 0x13,       // f32x4.splat(a)
                    0x20, 1, 0xfd, 0x13,       // f32x4.splat(b)
                    0x20, 2, 0xfd, 0x13,       // f32x4.splat(c)
                    0xfd, 0x85, 0x02,          // f32x4.relaxed_madd (0xfd 0x105)
                    0xfd, 0x1f, 0x00,          // f32x4.extract_lane 0
                  ]),
                ])),
              ]);
              const { instance } = await WebAssembly.instantiate(bytes);
              const out = instance.exports.madd(3.0, 4.0, 5.0);
              if (Math.abs(out - 17.0) > 1e-5) {
                throw new Error(`expected 17.0, got ${out}`);
              }
              return `f32x4.relaxed_madd(3,4,5)=${out}`;
            });

            // 16. JS String Builtins (wasm:js-string length & concat)
            await probe('js_string_builtins', async () => {
              const bytes = buildModule([
                sec(1, vec([
                  funcType([T.externref], [T.i32]),                     // type 0: length
                  funcType([T.externref, T.externref], [[0x64, T.externref]]), // type 1: concat -> (ref extern)
                ])),
                sec(2, vec([
                  [...str('wasm:js-string'), ...str('length'), 0x00, 0],
                  [...str('wasm:js-string'), ...str('concat'), 0x00, 1],
                ])),
                sec(3, vec([0, 1])), // func 2 = str_len, func 3 = str_concat
                sec(7, vec([
                  [...str('str_len'),    0x00, 2],
                  [...str('str_concat'), 0x00, 3],
                ])),
                sec(10, vec([
                  body([], [0x20, 0, 0x10, 0]),
                  body([], [0x20, 0, 0x20, 1, 0x10, 1]),
                ])),
              ]);
              const mod = await WebAssembly.compile(bytes, { builtins: ['js-string'] });
              const inst = await WebAssembly.instantiate(mod, {});
              const joined = inst.exports.str_concat('Astralis ', 'Wasm');
              const len = inst.exports.str_len(joined);
              if (joined !== 'Astralis Wasm' || len !== 13) {
                throw new Error(`unexpected js-string result: "${joined}" (${len})`);
              }
              return `concat="${joined}", len=${len}`;
            });

            return results;
            "#,
        )?;

        let ordered_features: &[(&str, bool)] = &[
            // (feature_key, required_in_spidermonkey)
            ("js_bigint_i64", true),
            ("bulk_memory", true),
            ("multi_value", true),
            ("mutable_globals", true),
            ("nontrapping_f2i", true),
            ("sign_extension", true),
            ("reference_types", true),
            ("simd_128", true),
            ("extended_const", true),
            ("tail_call", true),
            ("multi_memory", true),
            ("exception_handling_exnref", true),
            ("gc_and_typed_funcrefs", true),
            ("memory64", true),
            ("relaxed_simd", true),
            ("js_string_builtins", true),
        ];

        eprintln!("  --- WebAssembly Phase 5 Feature Compliance Matrix ---");
        let mut supported_count = 0usize;
        let mut missing_required = Vec::new();
        for &(feat, required) in ordered_features {
            let entry = &res[feat];
            let ok = entry["ok"] == true;
            if ok {
                supported_count += 1;
                eprintln!(
                    "    [SUPPORTED]   {feat:<28} ({})",
                    entry["detail"].as_str().unwrap_or("ok")
                );
            } else {
                let err = entry["error"].as_str().unwrap_or("unsupported");
                eprintln!("    [UNSUPPORTED] {feat:<28} ({err})");
                if required {
                    missing_required.push(format!("{feat}: {err}"));
                }
            }
        }
        eprintln!(
            "  --- WebAssembly Phase 5 Score: {supported_count}/{} ---",
            ordered_features.len()
        );

        if !missing_required.is_empty() {
            return Err(format!(
                "One or more Phase 5 WebAssembly features failed ({}/{} supported):\n  - {}",
                supported_count,
                ordered_features.len(),
                missing_required.join("\n  - ")
            ));
        }

        Ok(())
    });

    suite.finish();
}
