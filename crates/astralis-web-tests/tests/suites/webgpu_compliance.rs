//! WebGPU Specification, Shader Compiler (Naga), Pipeline/Swapchain, and SpiderMonkey AVX2
//! Regression Test Suite.
//!
//! Covers:
//! 1. **WGSL Abstract-Float Math Builtin Compilation & Rendering** (Slop New York regressions):
//!    - Player NYC Yellow Taxi body (`shader_224`): `mix(0.22, 0.52, 0.0)` and `mix(0.84, 0.22, 0.0)`
//!    - Player NYC Yellow Taxi wheels (`shader_228`): `let c = mix(0.04, mix(0.84, 0.22, 0.0), v);`
//!    - Flatiron landmark (`shader_130`): `mix(0.34, 0.66, fract((0.5 * 7.7)))`
//!    - Vector + scalar `mix(vec3(...), vec3(...), 0.25)`, `smoothstep(0.0, 1.0, 0.5)`, and
//!      `transpose(mat2x2(1.0, 2.0, 3.0, 4.0))`
//!    - Verifies `shaderModule.getCompilationInfo()` has 0 errors, creates a real
//!      `GPURenderPipeline`, draws a fullscreen triangle, and verifies exact pixel readback.
//! 2. **Batched Render Pass, Swapchain Ring Reuse & `queue.writeBuffer` Staging Belt Integrity**:
//!    - Runs 6 consecutive `requestAnimationFrame` frames on a `GPUCanvasContext` with batched
//!      `setPipeline`/`setBindGroup`/`setVertexBuffer`/`setIndexBuffer`/`drawIndexed` calls and
//!      40 `queue.writeBuffer` uniform updates per frame ranging from 16 B to 16 KB.
//!    - Verifies 0 validation/uncaptured WebGPU errors and exact rendered pixel output reflecting
//!      the latest uniform updates (proving staging-belt ordering and swapchain texture reuse).
//! 3. **`GPUComputePassEncoder` Batching & Storage Buffer Readback**:
//!    - Batches multiple compute pipelines and bind groups in a single compute pass, copies both
//!      storage buffers into a `MAP_READ` buffer, and verifies all 128 computed `u32` elements.
//! 4. **SpiderMonkey x86-64 AVX2 `indexOf` + FP Loop Regression**:
//!    - Warms up a 2M-iteration floating-point loop (`t0`), invokes `Check4x32Bytes` triggers
//!      (`'\u0100'.repeat(48).indexOf('\u0101')` and `new Float64Array(12).indexOf(99.5)`) plus
//!      8/16/32/64-bit found/not-found `.indexOf()` correctness checks, then re-measures `t1`
//!      and asserts `t1 < max(t0 * 5.0, 30.0)` (guarding against the ~200x missing-`vzeroupper`
//!      AVX-SSE transition stall).

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};
use serde_json::Value as JsonValue;

fn assert_rgba_near(
    actual: &JsonValue,
    expected: [u8; 4],
    tol: i32,
    label: &str,
) -> Result<(), String> {
    let arr = actual
        .as_array()
        .ok_or_else(|| format!("{label}: expected RGBA array, got {actual}"))?;
    if arr.len() != 4 {
        return Err(format!("{label}: expected 4 channels, got {arr:?}"));
    }
    let got: Vec<i32> = arr
        .iter()
        .map(|v| v.as_i64().unwrap_or(-999) as i32)
        .collect();
    for (&got_ch, &exp_ch) in got.iter().zip(&expected) {
        if (got_ch - exp_ch as i32).abs() > tol {
            return Err(format!(
                "{label}: expected RGBA {expected:?} (±{tol}), got {got:?}"
            ));
        }
    }
    Ok(())
}

pub fn run(harness: &SpecHarness) {
    let mut suite = SpecSuiteRunner::new("webgpu_compliance");

    suite.run("wgsl_abstract_float_math_builtins_compile_and_render", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gpu\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            if (!navigator.gpu) {
              return { available: false, reason: 'navigator.gpu is unavailable' };
            }
            const adapter = await navigator.gpu.requestAdapter();
            if (!adapter) {
              return { available: false, reason: 'navigator.gpu.requestAdapter() returned null' };
            }

            const device = await adapter.requestDevice();
            const uncapturedErrors = [];
            device.addEventListener('uncapturederror', (ev) => {
              uncapturedErrors.push(ev.error ? ev.error.message : String(ev));
            });

            const wgsl = `
              @vertex
              fn vs_main(@builtin(vertex_index) vid: u32) -> @builtin(position) vec4<f32> {
                var pos = array<vec2<f32>, 3>(
                  vec2<f32>(-1.0, -1.0),
                  vec2<f32>( 3.0, -1.0),
                  vec2<f32>(-1.0,  3.0),
                );
                return vec4<f32>(pos[vid], 0.0, 1.0);
              }

              @fragment
              fn fs_main(@builtin(position) frag_pos: vec4<f32>) -> @location(0) vec4<f32> {
                // Exact Slop NY Player Taxi Body (shader_224)
                var nodeVar1: f32 = mix(0.22, 0.52, 0.0);
                var nodeVar2: f32 = mix(0.84, 0.22, 0.0);

                // Exact Slop NY Player Taxi Wheels (shader_228) with runtime f32 interpolant
                let v: f32 = select(0.5, 0.5, frag_pos.y >= 0.0);
                let c = mix(0.04, mix(0.84, 0.22, 0.0), v);

                // Exact Slop NY Flatiron Landmark (shader_130)
                let landmark: f32 = mix(0.34, 0.66, fract((0.5 * 7.7)));

                // Vector + scalar mix, smoothstep, and transpose with abstract float literals
                let vec_mix: vec3<f32> = mix(vec3(0.0, 0.5, 1.0), vec3(1.0, 0.5, 0.0), 0.25);
                let sm: f32 = smoothstep(0.0, 1.0, 0.5);
                let mt: mat2x2<f32> = transpose(mat2x2(1.0, 2.0, 3.0, 4.0));

                if (frag_pos.x < 32.0) {
                  return vec4<f32>(nodeVar1, nodeVar2, c, landmark);
                }
                let alpha = clamp(mt[0][1] * 0.25 + vec_mix.y * 0.2, 0.0, 1.0);
                return vec4<f32>(vec_mix.x, sm, vec_mix.z, alpha);
              }
            `;

            device.pushErrorScope('validation');
            const shaderModule = device.createShaderModule({ code: wgsl });
            const compInfo = await shaderModule.getCompilationInfo();
            const compileErrors = compInfo.messages
              .filter((m) => m.type === 'error')
              .map((m) => `${m.lineNum}:${m.linePos} ${m.message}`);

            const pipeline = device.createRenderPipeline({
              layout: 'auto',
              vertex: {
                module: shaderModule,
                entryPoint: 'vs_main',
              },
              fragment: {
                module: shaderModule,
                entryPoint: 'fs_main',
                targets: [{ format: 'rgba8unorm' }],
              },
              primitive: { topology: 'triangle-list' },
            });

            const width = 64;
            const height = 64;
            const bytesPerRow = width * 4; // 256 (aligned to COPY_BYTES_PER_ROW_ALIGNMENT)
            const targetTex = device.createTexture({
              size: [width, height, 1],
              format: 'rgba8unorm',
              usage: GPUTextureUsage.RENDER_ATTACHMENT | GPUTextureUsage.COPY_SRC,
            });
            const readback = device.createBuffer({
              size: bytesPerRow * height,
              usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
            });

            const encoder = device.createCommandEncoder();
            const pass = encoder.beginRenderPass({
              colorAttachments: [
                {
                  view: targetTex.createView(),
                  loadOp: 'clear',
                  clearValue: { r: 0.0, g: 0.0, b: 0.0, a: 0.0 },
                  storeOp: 'store',
                },
              ],
            });
            pass.setPipeline(pipeline);
            pass.draw(3);
            pass.end();

            encoder.copyTextureToBuffer(
              { texture: targetTex },
              { buffer: readback, bytesPerRow },
              [width, height, 1]
            );
            device.queue.submit([encoder.finish()]);

            await readback.mapAsync(GPUMapMode.READ);
            const data = new Uint8Array(readback.getMappedRange());
            const leftOff = 32 * bytesPerRow + 16 * 4;
            const rightOff = 32 * bytesPerRow + 48 * 4;
            const pxLeft = Array.from(data.slice(leftOff, leftOff + 4));
            const pxRight = Array.from(data.slice(rightOff, rightOff + 4));
            readback.unmap();

            const validationErr = await device.popErrorScope();
            readback.destroy();
            targetTex.destroy();
            device.destroy();

            return {
              available: true,
              compileErrors,
              validationError: validationErr ? validationErr.message : null,
              uncapturedErrors,
              pxLeft,
              pxRight,
            };
            "#,
        )?;

        if res["available"] != true {
            eprintln!(
                "  [skip] WebGPU adapter unavailable (no GPU / Vulkan ICD): {}",
                res["reason"].as_str().unwrap_or("unknown")
            );
            return Ok(());
        }

        let compile_errors = res["compileErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected compileErrors array, got {res}"))?;
        assert!(
            compile_errors.is_empty(),
            "WGSL abstract-float math builtins must compile with 0 errors, got: {compile_errors:?}"
        );
        assert!(
            res["validationError"].is_null(),
            "Expected no WebGPU validation error, got: {}",
            res["validationError"]
        );
        let uncaptured = res["uncapturedErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected uncapturedErrors array, got {res}"))?;
        assert!(
            uncaptured.is_empty(),
            "Expected 0 uncaptured WebGPU errors, got: {uncaptured:?}"
        );

        // Left half: (0.22, 0.84, 0.44, 0.612) -> [56, 214, 112, 156]
        assert_rgba_near(
            &res["pxLeft"],
            [56, 214, 112, 156],
            2,
            "left half (taxi body/wheels/Flatiron abstract mix)",
        )?;
        // Right half: (0.25, 0.50, 0.75, 0.85) -> [64, 128, 191, 217]
        assert_rgba_near(
            &res["pxRight"],
            [64, 128, 191, 217],
            2,
            "right half (vec3 mix, smoothstep, transpose)",
        )?;
        Ok(())
    });

    suite.run("batched_render_pass_swapchain_ring_and_staging_belt", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gpu-canvas\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            if (!navigator.gpu) {
              return { available: false, reason: 'navigator.gpu is unavailable' };
            }
            const adapter = await navigator.gpu.requestAdapter();
            if (!adapter) {
              return { available: false, reason: 'navigator.gpu.requestAdapter() returned null' };
            }

            const device = await adapter.requestDevice();
            const uncapturedErrors = [];
            device.addEventListener('uncapturederror', (ev) => {
              uncapturedErrors.push(ev.error ? ev.error.message : String(ev));
            });

            const canvas = document.getElementById('gpu-canvas');
            const ctx = canvas.getContext('webgpu');
            if (!ctx) {
              device.destroy();
              return { available: false, reason: 'canvas.getContext("webgpu") returned null' };
            }

            const format = navigator.gpu.getPreferredCanvasFormat();
            ctx.configure({
              device,
              format,
              usage: GPUTextureUsage.RENDER_ATTACHMENT | GPUTextureUsage.COPY_SRC,
              alphaMode: 'opaque',
            });

            device.pushErrorScope('validation');

            const shaderCode = `
              struct SmallUbo {
                color: vec4<f32>,
              };
              struct LargeUbo {
                words: array<vec4<f32>, 1024>,
              };

              @group(0) @binding(0) var<uniform> u_small: SmallUbo;
              @group(0) @binding(1) var<uniform> u_large: LargeUbo;

              @vertex
              fn vs_main(@location(0) pos: vec2<f32>) -> @builtin(position) vec4<f32> {
                return vec4<f32>(pos, 0.0, 1.0);
              }

              @fragment
              fn fs_base() -> @location(0) vec4<f32> {
                return vec4<f32>(u_small.color.rgb, 1.0);
              }

              @fragment
              fn fs_combined() -> @location(0) vec4<f32> {
                let rgb = clamp(u_small.color.rgb + u_large.words[1023].rgb, vec3<f32>(0.0), vec3<f32>(1.0));
                return vec4<f32>(rgb, 1.0);
              }
            `;

            const module = device.createShaderModule({ code: shaderCode });
            const compInfo = await module.getCompilationInfo();
            const compileErrors = compInfo.messages
              .filter((m) => m.type === 'error')
              .map((m) => m.message);

            const bgl = device.createBindGroupLayout({
              entries: [
                { binding: 0, visibility: GPUShaderStage.FRAGMENT, buffer: { type: 'uniform' } },
                { binding: 1, visibility: GPUShaderStage.FRAGMENT, buffer: { type: 'uniform' } },
              ],
            });
            const pipelineLayout = device.createPipelineLayout({ bindGroupLayouts: [bgl] });

            const vertexBuffers = [
              {
                arrayStride: 8,
                attributes: [{ shaderLocation: 0, offset: 0, format: 'float32x2' }],
              },
            ];

            const pipelineA = device.createRenderPipeline({
              layout: pipelineLayout,
              vertex: { module, entryPoint: 'vs_main', buffers: vertexBuffers },
              fragment: { module, entryPoint: 'fs_base', targets: [{ format }] },
              primitive: { topology: 'triangle-list' },
            });
            const pipelineB = device.createRenderPipeline({
              layout: pipelineLayout,
              vertex: { module, entryPoint: 'vs_main', buffers: vertexBuffers },
              fragment: { module, entryPoint: 'fs_combined', targets: [{ format }] },
              primitive: { topology: 'triangle-list' },
            });

            const quadVerts = new Float32Array([-1, -1, 1, -1, 1, 1, -1, 1]);
            const vb0 = device.createBuffer({
              size: quadVerts.byteLength,
              usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST,
            });
            const vb1 = device.createBuffer({
              size: quadVerts.byteLength,
              usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST,
            });
            device.queue.writeBuffer(vb0, 0, quadVerts);
            device.queue.writeBuffer(vb1, 0, quadVerts);

            const quadIndices = new Uint16Array([0, 1, 2, 0, 2, 3]);
            const ib = device.createBuffer({
              size: quadIndices.byteLength,
              usage: GPUBufferUsage.INDEX | GPUBufferUsage.COPY_DST,
            });
            device.queue.writeBuffer(ib, 0, quadIndices);

            const smallUniformBuf = device.createBuffer({
              size: 256,
              usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
            });
            const largeUniformBuf = device.createBuffer({
              size: 16384, // 16 KB
              usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
            });
            const bindGroup = device.createBindGroup({
              layout: bgl,
              entries: [
                { binding: 0, resource: { buffer: smallUniformBuf } },
                { binding: 1, resource: { buffer: largeUniformBuf } },
              ],
            });

            const width = 64;
            const height = 64;
            const bytesPerRow = width * 4; // 256
            const readbackBuf = device.createBuffer({
              size: bytesPerRow * height,
              usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
            });

            // Reusable CPU-side scratch arrays spanning 16 B .. 16 KB
            const scratchSmall = [
              new Float32Array(4),    // 16 B
              new Float32Array(8),    // 32 B
              new Float32Array(16),   // 64 B
              new Float32Array(64),   // 256 B
            ];
            const scratchLarge = [
              new Float32Array(256),  // 1 KB
              new Float32Array(1024), // 4 KB
              new Float32Array(2048), // 8 KB
              new Float32Array(4096), // 16 KB
            ];

            const nextFrame = () => new Promise((resolve) => requestAnimationFrame(resolve));
            const totalFrames = 6;
            let writeBufferCalls = 0;

            for (let frame = 0; frame < totalFrames; frame++) {
              // 24 small writes (16 B .. 256 B) into smallUniformBuf; earlier writes carry decoy values
              for (let w = 0; w < 23; w++) {
                const arr = scratchSmall[w % scratchSmall.length];
                arr[0] = 0.95;
                arr[1] = 0.05;
                arr[2] = 0.90;
                arr[3] = 1.0;
                device.queue.writeBuffer(smallUniformBuf, 0, arr);
                writeBufferCalls++;
              }
              // Write #24 (16 B): authoritative base color for this frame
              const finalSmall = scratchSmall[0];
              if (frame === totalFrames - 1) {
                finalSmall[0] = 0.20;
                finalSmall[1] = 0.50;
                finalSmall[2] = 0.15;
                finalSmall[3] = 1.0;
              } else {
                finalSmall[0] = 0.10 * frame;
                finalSmall[1] = 0.15;
                finalSmall[2] = 0.20;
                finalSmall[3] = 1.0;
              }
              device.queue.writeBuffer(smallUniformBuf, 0, finalSmall);
              writeBufferCalls++;

              // 15 medium/large writes (1 KB .. 16 KB) into largeUniformBuf with decoy tail values
              for (let w = 0; w < 15; w++) {
                const arr = scratchLarge[w % scratchLarge.length];
                arr.fill(0.85);
                device.queue.writeBuffer(largeUniformBuf, 0, arr);
                writeBufferCalls++;
              }
              // Write #40 (full 16 KB): authoritative tail tint at u_large.words[1023]
              const finalLarge = scratchLarge[3];
              finalLarge.fill(0.0);
              if (frame === totalFrames - 1) {
                finalLarge[4092] = 0.30;
                finalLarge[4093] = 0.20;
                finalLarge[4094] = 0.65;
                finalLarge[4095] = 0.0;
              } else {
                finalLarge[4092] = 0.05;
                finalLarge[4093] = 0.05;
                finalLarge[4094] = 0.05;
                finalLarge[4095] = 0.0;
              }
              device.queue.writeBuffer(largeUniformBuf, 0, finalLarge);
              writeBufferCalls++;

              const canvasTex = ctx.getCurrentTexture();
              const encoder = device.createCommandEncoder();
              const pass = encoder.beginRenderPass({
                colorAttachments: [
                  {
                    view: canvasTex.createView(),
                    loadOp: 'clear',
                    clearValue: { r: 0.0, g: 0.0, b: 0.0, a: 1.0 },
                    storeOp: 'store',
                  },
                ],
              });

              // Exercise batched render-pass commands across alternating pipelines & vertex buffers,
              // finishing on pipelineB so the final pixel reflects smallUniformBuf + largeUniformBuf[1023].
              for (let d = 0; d < 12; d++) {
                pass.setPipeline(d % 2 === 0 ? pipelineA : pipelineB);
                pass.setBindGroup(0, bindGroup);
                pass.setVertexBuffer(0, d % 2 === 0 ? vb0 : vb1);
                pass.setIndexBuffer(ib, 'uint16');
                pass.drawIndexed(6);
              }
              pass.end();

              if (frame === totalFrames - 1) {
                encoder.copyTextureToBuffer(
                  { texture: canvasTex },
                  { buffer: readbackBuf, bytesPerRow },
                  [width, height, 1]
                );
              }

              device.queue.submit([encoder.finish()]);
              await nextFrame();
            }

            await readbackBuf.mapAsync(GPUMapMode.READ);
            const raw = new Uint8Array(readbackBuf.getMappedRange());
            const centerOff = 32 * bytesPerRow + 32 * 4;
            const c0 = raw[centerOff];
            const c1 = raw[centerOff + 1];
            const c2 = raw[centerOff + 2];
            const c3 = raw[centerOff + 3];
            readbackBuf.unmap();

            const pxRgba = format === 'bgra8unorm' ? [c2, c1, c0, c3] : [c0, c1, c2, c3];
            const validationErr = await device.popErrorScope();

            readbackBuf.destroy();
            smallUniformBuf.destroy();
            largeUniformBuf.destroy();
            vb0.destroy();
            vb1.destroy();
            ib.destroy();
            ctx.unconfigure();
            device.destroy();

            return {
              available: true,
              format,
              framesRendered: totalFrames,
              writeBufferCalls,
              compileErrors,
              validationError: validationErr ? validationErr.message : null,
              uncapturedErrors,
              pxRgba,
            };
            "#,
        )?;

        if res["available"] != true {
            eprintln!(
                "  [skip] WebGPU canvas unavailable: {}",
                res["reason"].as_str().unwrap_or("unknown")
            );
            return Ok(());
        }

        let compile_errors = res["compileErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected compileErrors array, got {res}"))?;
        assert!(
            compile_errors.is_empty(),
            "Expected 0 shader compilation errors, got: {compile_errors:?}"
        );
        assert!(
            res["validationError"].is_null(),
            "Expected no WebGPU validation error across 6 swapchain frames, got: {}",
            res["validationError"]
        );
        let uncaptured = res["uncapturedErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected uncapturedErrors array, got {res}"))?;
        assert!(
            uncaptured.is_empty(),
            "Expected 0 uncaptured WebGPU errors across 6 swapchain frames, got: {uncaptured:?}"
        );
        assert_eq!(res["framesRendered"], 6);
        assert_eq!(res["writeBufferCalls"], 240);

        // Final frame: small (0.20, 0.50, 0.15) + large[1023] (0.30, 0.20, 0.65)
        // = (0.50, 0.70, 0.80, 1.0) -> [128, 179, 204, 255]
        eprintln!(
            "  [info] WebGPU swapchain ({}): 6 frames, 240 writeBuffer calls, center RGBA={}",
            res["format"].as_str().unwrap_or(""),
            res["pxRgba"]
        );
        assert_rgba_near(
            &res["pxRgba"],
            [128, 179, 204, 255],
            2,
            "final swapchain frame after 240 writeBuffer updates",
        )?;
        Ok(())
    });

    suite.run("compute_pass_encoder_batch_and_readback", || {
        let view = harness.load_html("<!DOCTYPE html><html><body></body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            if (!navigator.gpu) {
              return { available: false, reason: 'navigator.gpu is unavailable' };
            }
            const adapter = await navigator.gpu.requestAdapter();
            if (!adapter) {
              return { available: false, reason: 'navigator.gpu.requestAdapter() returned null' };
            }

            const device = await adapter.requestDevice();
            const uncapturedErrors = [];
            device.addEventListener('uncapturederror', (ev) => {
              uncapturedErrors.push(ev.error ? ev.error.message : String(ev));
            });

            device.pushErrorScope('validation');

            const computeCode = `
              struct Params {
                mul: u32,
                add_a: u32,
                add_b: u32,
                _pad: u32,
              };

              @group(0) @binding(0) var<uniform> params: Params;
              @group(0) @binding(1) var<storage, read_write> out_buf: array<u32, 64>;

              @compute @workgroup_size(64)
              fn cs_linear(@builtin(global_invocation_id) gid: vec3<u32>) {
                let idx = gid.x;
                out_buf[idx] = idx * params.mul + params.add_a;
              }

              @compute @workgroup_size(64)
              fn cs_quadratic(@builtin(global_invocation_id) gid: vec3<u32>) {
                let idx = gid.x;
                out_buf[idx] = idx * idx + params.add_b;
              }
            `;

            const module = device.createShaderModule({ code: computeCode });
            const compInfo = await module.getCompilationInfo();
            const compileErrors = compInfo.messages
              .filter((m) => m.type === 'error')
              .map((m) => m.message);

            const bgl = device.createBindGroupLayout({
              entries: [
                { binding: 0, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'uniform' } },
                { binding: 1, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
              ],
            });
            const layout = device.createPipelineLayout({ bindGroupLayouts: [bgl] });

            const pipeLinear = device.createComputePipeline({
              layout,
              compute: { module, entryPoint: 'cs_linear' },
            });
            const pipeQuadratic = device.createComputePipeline({
              layout,
              compute: { module, entryPoint: 'cs_quadratic' },
            });

            const paramsBuf = device.createBuffer({
              size: 16,
              usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
            });
            device.queue.writeBuffer(paramsBuf, 0, new Uint32Array([3, 7, 11, 0]));

            const bufA = device.createBuffer({
              size: 256,
              usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
            });
            const bufB = device.createBuffer({
              size: 256,
              usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
            });
            const readback = device.createBuffer({
              size: 512,
              usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
            });

            const bgA = device.createBindGroup({
              layout: bgl,
              entries: [
                { binding: 0, resource: { buffer: paramsBuf } },
                { binding: 1, resource: { buffer: bufA } },
              ],
            });
            const bgB = device.createBindGroup({
              layout: bgl,
              entries: [
                { binding: 0, resource: { buffer: paramsBuf } },
                { binding: 1, resource: { buffer: bufB } },
              ],
            });

            const encoder = device.createCommandEncoder();
            const cpass = encoder.beginComputePass();
            cpass.setPipeline(pipeLinear);
            cpass.setBindGroup(0, bgA);
            cpass.dispatchWorkgroups(1);
            cpass.setPipeline(pipeQuadratic);
            cpass.setBindGroup(0, bgB);
            cpass.dispatchWorkgroups(1);
            cpass.end();

            encoder.copyBufferToBuffer(bufA, 0, readback, 0, 256);
            encoder.copyBufferToBuffer(bufB, 0, readback, 256, 256);
            device.queue.submit([encoder.finish()]);

            await readback.mapAsync(GPUMapMode.READ);
            const vals = Array.from(new Uint32Array(readback.getMappedRange()));
            readback.unmap();

            const validationErr = await device.popErrorScope();
            readback.destroy();
            bufA.destroy();
            bufB.destroy();
            paramsBuf.destroy();
            device.destroy();

            return {
              available: true,
              compileErrors,
              validationError: validationErr ? validationErr.message : null,
              uncapturedErrors,
              outA: vals.slice(0, 64),
              outB: vals.slice(64, 128),
            };
            "#,
        )?;

        if res["available"] != true {
            eprintln!(
                "  [skip] WebGPU compute unavailable: {}",
                res["reason"].as_str().unwrap_or("unknown")
            );
            return Ok(());
        }

        let compile_errors = res["compileErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected compileErrors array, got {res}"))?;
        assert!(
            compile_errors.is_empty(),
            "Compute WGSL compile errors: {compile_errors:?}"
        );
        assert!(
            res["validationError"].is_null(),
            "Compute validation error: {}",
            res["validationError"]
        );
        let uncaptured = res["uncapturedErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected uncapturedErrors array, got {res}"))?;
        assert!(
            uncaptured.is_empty(),
            "Compute uncaptured errors: {uncaptured:?}"
        );

        let out_a = res["outA"]
            .as_array()
            .ok_or_else(|| format!("Expected outA array, got {res}"))?;
        let out_b = res["outB"]
            .as_array()
            .ok_or_else(|| format!("Expected outB array, got {res}"))?;
        assert_eq!(out_a.len(), 64);
        assert_eq!(out_b.len(), 64);
        for (idx, (val_a, val_b)) in out_a.iter().zip(out_b.iter()).enumerate() {
            let i = idx as u64;
            let expected_a = i * 3 + 7;
            let expected_b = i * i + 11;
            assert_eq!(val_a.as_u64(), Some(expected_a), "bufA[{idx}] mismatch");
            assert_eq!(val_b.as_u64(), Some(expected_b), "bufB[{idx}] mismatch");
        }
        Ok(())
    });

    suite.run("spidermonkey_avx2_indexof_fp_loop_regression", || {
        let view = harness.load_html("<!DOCTYPE html><html><body></body></html>")?;

        let res = harness.eval_json(
            &view,
            r#"
            function fpLoop(n) {
              let s = 0.0;
              for (let i = 0; i < n; i++) {
                s += i * 1.0001;
              }
              return s;
            }

            function measureMin(runs) {
              let best = Infinity;
              let lastSum = 0.0;
              for (let r = 0; r < runs; r++) {
                const start = performance.now();
                lastSum = fpLoop(2000000);
                const dt = performance.now() - start;
                if (dt < best) best = dt;
              }
              return { ms: best, sum: lastSum };
            }

            // Warm up SpiderMonkey Ion JIT thoroughly before measuring baseline t0.
            for (let w = 0; w < 5; w++) fpLoop(200000);
            fpLoop(2000000);
            fpLoop(2000000);

            const baseline = measureMin(3);

            // Trigger #1: 16-bit string Check4x32Bytes<char16_t> (96 bytes, not found)
            const twoByteNotFound = '\u0100'.repeat(48).indexOf('\u0101');
            const afterStr = measureMin(2);

            // Trigger #2: 64-bit typed array Check4x32Bytes<uint64_t> (96 bytes, not found)
            const f64NotFound = new Float64Array(12).indexOf(99.5);
            const afterF64 = measureMin(2);

            // Exhaustive 8/16/32/64-bit found & not-found correctness matrix
            // covering short (<32 B), Check4x32Bytes (32..127 B), and long (>=128 B) buffers.
            const checks = {};

            // 8-bit: Latin1 String & Uint8Array
            checks.str8ShortFound = 'abcdefgh'.indexOf('f') === 5;
            checks.str8ShortMiss = 'abcdefgh'.indexOf('z') === -1;
            checks.str8MedFound = ('a'.repeat(40) + 'b' + 'a'.repeat(7)).indexOf('b') === 40;
            checks.str8MedMiss = 'a'.repeat(48).indexOf('b') === -1;
            checks.str8LongFound = ('a'.repeat(200) + 'b' + 'a'.repeat(10)).indexOf('b') === 200;
            checks.str8LongMiss = 'a'.repeat(200).indexOf('b') === -1;

            const u8Med = new Uint8Array(48);
            checks.u8MedMiss = u8Med.indexOf(42) === -1;
            u8Med[37] = 42;
            checks.u8MedFound = u8Med.indexOf(42) === 37;
            const u8Long = new Uint8Array(160);
            checks.u8LongMiss = u8Long.indexOf(42) === -1;
            u8Long[145] = 42;
            checks.u8LongFound = u8Long.indexOf(42) === 145;

            // 16-bit: TwoByte String & Uint16Array
            checks.str16ShortFound = '\u0100\u0100\u0101\u0100'.indexOf('\u0101') === 2;
            checks.str16MedFound = ('\u0100'.repeat(35) + '\u0101' + '\u0100'.repeat(12)).indexOf('\u0101') === 35;
            checks.str16MedMiss = twoByteNotFound === -1;
            checks.str16LongFound = ('\u0100'.repeat(100) + '\u0101' + '\u0100'.repeat(10)).indexOf('\u0101') === 100;
            checks.str16LongMiss = '\u0100'.repeat(100).indexOf('\u0101') === -1;

            const u16Med = new Uint16Array(24);
            checks.u16MedMiss = u16Med.indexOf(0x1234) === -1;
            u16Med[19] = 0x1234;
            checks.u16MedFound = u16Med.indexOf(0x1234) === 19;
            const u16Long = new Uint16Array(90);
            checks.u16LongMiss = u16Long.indexOf(0x1234) === -1;
            u16Long[77] = 0x1234;
            checks.u16LongFound = u16Long.indexOf(0x1234) === 77;

            // 32-bit: Uint32Array & Float32Array
            const u32Med = new Uint32Array(16);
            checks.u32MedMiss = u32Med.indexOf(0xdeadbeef) === -1;
            u32Med[11] = 0xdeadbeef;
            checks.u32MedFound = u32Med.indexOf(0xdeadbeef) === 11;
            const u32Long = new Uint32Array(48);
            checks.u32LongMiss = u32Long.indexOf(0xdeadbeef) === -1;
            u32Long[41] = 0xdeadbeef;
            checks.u32LongFound = u32Long.indexOf(0xdeadbeef) === 41;

            const f32Med = new Float32Array(16);
            checks.f32MedMiss = f32Med.indexOf(3.5) === -1;
            f32Med[9] = 3.5;
            checks.f32MedFound = f32Med.indexOf(3.5) === 9;

            // 64-bit: Float64Array & BigUint64Array
            checks.f64MedMiss = f64NotFound === -1;
            const f64Med = new Float64Array(12);
            f64Med[9] = 99.5;
            checks.f64MedFound = f64Med.indexOf(99.5) === 9;
            const f64Long = new Float64Array(32);
            checks.f64LongMiss = f64Long.indexOf(99.5) === -1;
            f64Long[27] = 99.5;
            checks.f64LongFound = f64Long.indexOf(99.5) === 27;

            const u64Med = new BigUint64Array(12);
            checks.u64MedMiss = u64Med.indexOf(123456789012345n) === -1;
            u64Med[7] = 123456789012345n;
            checks.u64MedFound = u64Med.indexOf(123456789012345n) === 7;

            // Final post-matrix FP loop measurement right after 64-bit SIMD indexOf
            const afterAll = measureMin(2);

            return {
              t0: baseline.ms,
              t1AfterStr: afterStr.ms,
              t1AfterF64: afterF64.ms,
              t1AfterAll: afterAll.ms,
              sum0: baseline.sum,
              sum1: afterStr.sum,
              sum2: afterF64.sum,
              sum3: afterAll.sum,
              checks,
            };
            "#,
        )?;

        let checks = res["checks"]
            .as_object()
            .ok_or_else(|| format!("Expected checks object, got {res}"))?;
        for (name, val) in checks {
            assert_eq!(
                val.as_bool(),
                Some(true),
                "indexOf correctness check `{name}` failed (got {val})"
            );
        }

        let sum0 = res["sum0"].as_f64().unwrap_or(0.0);
        let sum1 = res["sum1"].as_f64().unwrap_or(0.0);
        let sum2 = res["sum2"].as_f64().unwrap_or(0.0);
        let sum3 = res["sum3"].as_f64().unwrap_or(0.0);
        assert!(sum0 > 1e12, "FP loop sum unexpectedly small: {sum0}");
        assert_eq!(sum0, sum1, "FP loop sum mismatch after string indexOf");
        assert_eq!(sum0, sum2, "FP loop sum mismatch after Float64Array indexOf");
        assert_eq!(sum0, sum3, "FP loop sum mismatch after full indexOf matrix");

        let t0 = res["t0"].as_f64().unwrap_or(f64::INFINITY);
        let t1_str = res["t1AfterStr"].as_f64().unwrap_or(f64::INFINITY);
        let t1_f64 = res["t1AfterF64"].as_f64().unwrap_or(f64::INFINITY);
        let t1_all = res["t1AfterAll"].as_f64().unwrap_or(f64::INFINITY);
        let limit = (t0 * 5.0).max(30.0);

        eprintln!(
            "  [info] SpiderMonkey AVX2 FP loop (2M iters): t0={t0:.2} ms, \
             after_str={t1_str:.2} ms, after_f64={t1_f64:.2} ms, after_all={t1_all:.2} ms \
             (limit={limit:.2} ms)"
        );

        assert!(
            t1_str < limit,
            "AVX-SSE transition stall detected after TwoByte String.indexOf: \
             t1={t1_str:.2} ms >= limit {limit:.2} ms (baseline t0={t0:.2} ms)"
        );
        assert!(
            t1_f64 < limit,
            "AVX-SSE transition stall detected after Float64Array.indexOf: \
             t1={t1_f64:.2} ms >= limit {limit:.2} ms (baseline t0={t0:.2} ms)"
        );
        assert!(
            t1_all < limit,
            "AVX-SSE transition stall detected after 8/16/32/64-bit indexOf matrix: \
             t1={t1_all:.2} ms >= limit {limit:.2} ms (baseline t0={t0:.2} ms)"
        );
        Ok(())
    });

    suite.run("occlusion_query_set_render_pass_readback", || {
        let view = harness.load_html("<!DOCTYPE html><html><body></body></html>")?;

        let res = harness.eval_async_json(
            &view,
            r#"
            if (!navigator.gpu) {
              return { available: false, reason: 'navigator.gpu is unavailable' };
            }
            const hasBegin = typeof GPURenderPassEncoder.prototype.beginOcclusionQuery === 'function';
            const hasEnd = typeof GPURenderPassEncoder.prototype.endOcclusionQuery === 'function';
            const adapter = await navigator.gpu.requestAdapter();
            if (!adapter) {
              return { available: false, hasBegin, hasEnd, reason: 'navigator.gpu.requestAdapter() returned null' };
            }

            const device = await adapter.requestDevice();
            const uncapturedErrors = [];
            device.addEventListener('uncapturederror', (ev) => {
              uncapturedErrors.push(ev.error ? ev.error.message : String(ev));
            });

            device.pushErrorScope('validation');

            const shaderCode = `
              @vertex
              fn vs_front(@builtin(vertex_index) vid: u32) -> @builtin(position) vec4<f32> {
                var pos = array<vec2<f32>, 3>(
                  vec2<f32>(-1.0, -1.0),
                  vec2<f32>( 3.0, -1.0),
                  vec2<f32>(-1.0,  3.0),
                );
                return vec4<f32>(pos[vid], 0.2, 1.0);
              }

              @vertex
              fn vs_back(@builtin(vertex_index) vid: u32) -> @builtin(position) vec4<f32> {
                var pos = array<vec2<f32>, 3>(
                  vec2<f32>(-0.5, -0.5),
                  vec2<f32>( 0.5, -0.5),
                  vec2<f32>( 0.0,  0.5),
                );
                return vec4<f32>(pos[vid], 0.8, 1.0);
              }

              @fragment
              fn fs_main() -> @location(0) vec4<f32> {
                return vec4<f32>(1.0, 0.8, 0.1, 1.0);
              }
            `;

            const module = device.createShaderModule({ code: shaderCode });
            const depthStencil = {
              format: 'depth24plus',
              depthWriteEnabled: true,
              depthCompare: 'less',
            };
            const pipeFront = device.createRenderPipeline({
              layout: 'auto',
              vertex: { module, entryPoint: 'vs_front' },
              fragment: { module, entryPoint: 'fs_main', targets: [{ format: 'rgba8unorm' }] },
              primitive: { topology: 'triangle-list' },
              depthStencil,
            });
            const pipeBack = device.createRenderPipeline({
              layout: 'auto',
              vertex: { module, entryPoint: 'vs_back' },
              fragment: { module, entryPoint: 'fs_main', targets: [{ format: 'rgba8unorm' }] },
              primitive: { topology: 'triangle-list' },
              depthStencil,
            });

            const colorTex = device.createTexture({
              size: [32, 32, 1],
              format: 'rgba8unorm',
              usage: GPUTextureUsage.RENDER_ATTACHMENT,
            });
            const depthTex = device.createTexture({
              size: [32, 32, 1],
              format: 'depth24plus',
              usage: GPUTextureUsage.RENDER_ATTACHMENT,
            });
            const querySet = device.createQuerySet({ type: 'occlusion', count: 2 });
            const resolveBuf = device.createBuffer({
              size: 16,
              usage: GPUBufferUsage.QUERY_RESOLVE | GPUBufferUsage.COPY_SRC,
            });
            const readbackBuf = device.createBuffer({
              size: 16,
              usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
            });

            const encoder = device.createCommandEncoder();
            const pass = encoder.beginRenderPass({
              colorAttachments: [{
                view: colorTex.createView(),
                loadOp: 'clear',
                clearValue: { r: 0, g: 0, b: 0, a: 1 },
                storeOp: 'store',
              }],
              depthStencilAttachment: {
                view: depthTex.createView(),
                depthClearValue: 1.0,
                depthLoadOp: 'clear',
                depthStoreOp: 'store',
              },
              occlusionQuerySet: querySet,
            });

            // Query 0: fullscreen front triangle at z=0.2 (must pass depth test)
            pass.setPipeline(pipeFront);
            pass.beginOcclusionQuery(0);
            pass.draw(3);
            pass.endOcclusionQuery();

            // Query 1: smaller back triangle at z=0.8 completely occluded by z=0.2
            pass.setPipeline(pipeBack);
            pass.beginOcclusionQuery(1);
            pass.draw(3);
            pass.endOcclusionQuery();

            pass.end();

            encoder.resolveQuerySet(querySet, 0, 2, resolveBuf, 0);
            encoder.copyBufferToBuffer(resolveBuf, 0, readbackBuf, 0, 16);
            device.queue.submit([encoder.finish()]);

            await readbackBuf.mapAsync(GPUMapMode.READ);
            const counts = Array.from(new BigUint64Array(readbackBuf.getMappedRange()), (v) => Number(v));
            readbackBuf.unmap();

            const validationErr = await device.popErrorScope();
            readbackBuf.destroy();
            resolveBuf.destroy();
            querySet.destroy();
            depthTex.destroy();
            colorTex.destroy();
            device.destroy();

            return {
              available: true,
              hasBegin,
              hasEnd,
              validationError: validationErr ? validationErr.message : null,
              uncapturedErrors,
              query0: counts[0],
              query1: counts[1],
            };
            "#,
        )?;

        if res["available"] != true {
            // Even without a WebGPU adapter, IDL exposure can be checked if navigator.gpu exists.
            if res["hasBegin"].is_boolean() {
                assert_eq!(res["hasBegin"], true, "beginOcclusionQuery must exist on prototype");
                assert_eq!(res["hasEnd"], true, "endOcclusionQuery must exist on prototype");
            }
            eprintln!(
                "  [skip] WebGPU occlusion query unavailable: {}",
                res["reason"].as_str().unwrap_or("unknown")
            );
            return Ok(());
        }

        assert_eq!(res["hasBegin"], true, "beginOcclusionQuery must exist on prototype");
        assert_eq!(res["hasEnd"], true, "endOcclusionQuery must exist on prototype");
        assert!(
            res["validationError"].is_null(),
            "Occlusion query validation error: {}",
            res["validationError"]
        );
        let uncaptured = res["uncapturedErrors"]
            .as_array()
            .ok_or_else(|| format!("Expected uncapturedErrors array, got {res}"))?;
        assert!(
            uncaptured.is_empty(),
            "Occlusion query uncaptured errors: {uncaptured:?}"
        );
        let q0 = res["query0"].as_u64().unwrap_or(0);
        let q1 = res["query1"].as_u64().unwrap_or(u64::MAX);
        assert!(
            q0 > 0,
            "Visible front draw occlusion query must pass (> 0 samples), got {q0}"
        );
        assert_eq!(
            q1, 0,
            "Fully occluded back draw occlusion query must report 0 passing samples, got {q1}"
        );
        Ok(())
    });

    suite.finish();
}
