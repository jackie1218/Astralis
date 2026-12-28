//! WebGL 1 & WebGL 2 Specification Compliance Test Suite.
//!
//! Covers:
//! - WebGL 1 (`canvas.getContext('webgl')`):
//!   - Context creation, `getParameter` (`VERSION`, `SHADING_LANGUAGE_VERSION`, `RENDERER`,
//!     `VENDOR`, `MAX_TEXTURE_SIZE`, `MAX_VERTEX_ATTRIBS`, `MAX_VIEWPORT_DIMS`)
//!   - `clearColor` + `clear(COLOR_BUFFER_BIT)` + scissor test + `readPixels` RGBA verification
//!   - GLSL ES 1.00 shader compilation, linking, uniform color, `ARRAY_BUFFER` `drawArrays`,
//!     alpha blending, and invalid-shader compile diagnostics
//!   - Indexed drawing (`ELEMENT_ARRAY_BUFFER` + `drawElements`) with per-vertex attributes
//!   - 2D texture upload (`texImage2D`) + fragment `texture2D` sampler verification
//!   - Offscreen framebuffer (`createFramebuffer` + color attachment texture + `readPixels`
//!     + render-to-texture sampling into default framebuffer)
//!   - Strict `gl.getError() === gl.NO_ERROR` checks throughout
//! - WebGL 2 (`canvas.getContext('webgl2')`):
//!   - Context creation (gracefully reporting if headless software GL is WebGL1-only vs WebGL2-capable)
//!   - VAO (`createVertexArray`), GLSL ES 3.00 (`#version 300 es`), Uniform Buffer Object
//!     (`UNIFORM_BUFFER` + `layout(std140)`), `drawArraysInstanced`, and sized `gl.RGBA8` `texImage2D`.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};
use serde_json::Value as JsonValue;

fn assert_rgba_near(actual: &JsonValue, expected: [u8; 4], tol: i32, label: &str) -> Result<(), String> {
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
    for i in 0..4 {
        if (got[i] - expected[i] as i32).abs() > tol {
            return Err(format!(
                "{label}: expected RGBA {expected:?} (±{tol}), got {got:?}"
            ));
        }
    }
    Ok(())
}

#[test]
fn webgl_compliance_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("webgl_compliance");

    suite.run("webgl1_context_parameters_clear_scissor_and_readpixels", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gl\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const canvas = document.getElementById('gl');
            const gl = canvas.getContext('webgl');
            if (!gl) return { available: false };

            const version = gl.getParameter(gl.VERSION);
            const slVersion = gl.getParameter(gl.SHADING_LANGUAGE_VERSION);
            const renderer = gl.getParameter(gl.RENDERER);
            const vendor = gl.getParameter(gl.VENDOR);
            const maxTex = gl.getParameter(gl.MAX_TEXTURE_SIZE);
            const maxAttribs = gl.getParameter(gl.MAX_VERTEX_ATTRIBS);
            const maxViewport = Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS));

            // Clear full viewport to rgb(51, 102, 153)
            gl.viewport(0, 0, 64, 64);
            gl.clearColor(0.2, 0.4, 0.6, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);

            const pxFull = new Uint8Array(4);
            gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxFull);

            // Scissor left half (0..32) and clear to red
            gl.enable(gl.SCISSOR_TEST);
            gl.scissor(0, 0, 32, 64);
            gl.clearColor(1.0, 0.0, 0.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.disable(gl.SCISSOR_TEST);

            const pxLeft = new Uint8Array(4);
            const pxRight = new Uint8Array(4);
            gl.readPixels(16, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxLeft);
            gl.readPixels(48, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxRight);

            return {
              available: true,
              version,
              slVersion,
              renderer,
              vendor,
              maxTex,
              maxAttribs,
              maxViewport,
              pxFull: Array.from(pxFull),
              pxLeft: Array.from(pxLeft),
              pxRight: Array.from(pxRight),
              noError: gl.getError() === gl.NO_ERROR,
            };
            "#,
        )?;

        assert_eq!(res["available"], true, "WebGL 1 context must be available");
        let version = res["version"].as_str().unwrap_or("");
        assert!(
            version.contains("WebGL"),
            "Expected gl.VERSION to contain 'WebGL', got `{version}`"
        );
        assert!(
            !res["renderer"].as_str().unwrap_or("").is_empty(),
            "gl.RENDERER must be non-empty"
        );
        assert!(
            res["maxTex"].as_i64().unwrap_or(0) >= 1024,
            "MAX_TEXTURE_SIZE must be >= 1024, got {}",
            res["maxTex"]
        );
        assert!(
            res["maxAttribs"].as_i64().unwrap_or(0) >= 8,
            "MAX_VERTEX_ATTRIBS must be >= 8, got {}",
            res["maxAttribs"]
        );
        eprintln!(
            "  [info] WebGL 1: version=`{}`, renderer=`{}`, maxTex={}",
            version,
            res["renderer"].as_str().unwrap_or(""),
            res["maxTex"]
        );

        assert_rgba_near(&res["pxFull"], [51, 102, 153, 255], 2, "clearColor readPixels")?;
        assert_rgba_near(&res["pxLeft"], [255, 0, 0, 255], 1, "scissor left readPixels")?;
        assert_rgba_near(&res["pxRight"], [51, 102, 153, 255], 2, "scissor right untouched")?;
        assert_eq!(res["noError"], true, "Expected gl.NO_ERROR");
        Ok(())
    });

    suite.run("webgl1_shaders_vbo_uniform_drawarrays_and_blending", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gl\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const gl = document.getElementById('gl').getContext('webgl');
            if (!gl) return { available: false };

            // 1. Verify invalid GLSL reports COMPILE_STATUS === false
            const badShader = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(badShader, 'this is not valid GLSL;');
            gl.compileShader(badShader);
            const badCompileStatus = gl.getShaderParameter(badShader, gl.COMPILE_STATUS);
            const badInfoLog = gl.getShaderInfoLog(badShader) || '';
            gl.deleteShader(badShader);

            // 2. Compile & link valid shader program with uniform color
            const vsSrc = `
              attribute vec2 aPos;
              void main() {
                gl_Position = vec4(aPos, 0.0, 1.0);
              }
            `;
            const fsSrc = `
              precision mediump float;
              uniform vec4 uColor;
              void main() {
                gl_FragColor = uColor;
              }
            `;
            const vs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(vs, vsSrc);
            gl.compileShader(vs);
            const vsOk = gl.getShaderParameter(vs, gl.COMPILE_STATUS);

            const fs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(fs, fsSrc);
            gl.compileShader(fs);
            const fsOk = gl.getShaderParameter(fs, gl.COMPILE_STATUS);

            const prog = gl.createProgram();
            gl.attachShader(prog, vs);
            gl.attachShader(prog, fs);
            gl.linkProgram(prog);
            const linkOk = gl.getProgramParameter(prog, gl.LINK_STATUS);
            gl.useProgram(prog);

            const posLoc = gl.getAttribLocation(prog, 'aPos');
            const colorLoc = gl.getUniformLocation(prog, 'uColor');

            // Clear to solid blue (0, 0, 255, 255)
            gl.viewport(0, 0, 64, 64);
            gl.clearColor(0.0, 0.0, 1.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);

            // Triangle covering lower-left half: (-1,-1), (1,-1), (-1,1)
            const vbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(
              gl.ARRAY_BUFFER,
              new Float32Array([-1.0, -1.0, 1.0, -1.0, -1.0, 1.0]),
              gl.STATIC_DRAW
            );
            gl.enableVertexAttribArray(posLoc);
            gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

            // Draw opaque green-teal triangle
            gl.uniform4f(colorLoc, 0.0, 1.0, 0.5, 1.0);
            gl.drawArrays(gl.TRIANGLES, 0, 3);

            const pxInside = new Uint8Array(4);
            const pxOutside = new Uint8Array(4);
            gl.readPixels(16, 16, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxInside);
            gl.readPixels(54, 54, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxOutside);

            // Draw 50% alpha red over blue background (full-screen quad) with SRC_ALPHA blending
            gl.clearColor(0.0, 0.0, 1.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.enable(gl.BLEND);
            gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
            gl.bufferData(
              gl.ARRAY_BUFFER,
              new Float32Array([-1, -1, 3, -1, -1, 3]),
              gl.STATIC_DRAW
            );
            gl.uniform4f(colorLoc, 1.0, 0.0, 0.0, 0.5);
            gl.drawArrays(gl.TRIANGLES, 0, 3);
            gl.disable(gl.BLEND);

            const pxBlend = new Uint8Array(4);
            gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxBlend);

            // Also verify blendFuncSeparate preserving opaque destination alpha (255)
            gl.clearColor(0.0, 0.0, 1.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.enable(gl.BLEND);
            gl.blendFuncSeparate(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA, gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
            gl.drawArrays(gl.TRIANGLES, 0, 3);
            gl.disable(gl.BLEND);

            const pxBlendSep = new Uint8Array(4);
            gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxBlendSep);

            return {
              available: true,
              badCompileStatus,
              badInfoLogNonEmpty: badInfoLog.length > 0,
              vsOk,
              fsOk,
              linkOk,
              pxInside: Array.from(pxInside),
              pxOutside: Array.from(pxOutside),
              pxBlend: Array.from(pxBlend),
              pxBlendSep: Array.from(pxBlendSep),
              noError: gl.getError() === gl.NO_ERROR,
            };
            "#,
        )?;

        assert_eq!(res["available"], true);
        assert_eq!(res["badCompileStatus"], false);
        assert_eq!(res["badInfoLogNonEmpty"], true);
        assert_eq!(res["vsOk"], true);
        assert_eq!(res["fsOk"], true);
        assert_eq!(res["linkOk"], true);
        assert_rgba_near(&res["pxInside"], [0, 255, 128, 255], 2, "triangle inside pixel")?;
        assert_rgba_near(&res["pxOutside"], [0, 0, 255, 255], 1, "triangle outside pixel")?;
        // blendFunc(SRC_ALPHA, ONE_MINUS_SRC_ALPHA): A_out = 0.5*0.5 + 1.0*0.5 = 0.75 (191/255)
        assert_rgba_near(&res["pxBlend"], [128, 0, 128, 191], 3, "alpha blend 50% red over blue")?;
        // blendFuncSeparate(..., ONE, ONE_MINUS_SRC_ALPHA): A_out = 0.5 + 1.0*0.5 = 1.0 (255/255)
        assert_rgba_near(
            &res["pxBlendSep"],
            [128, 0, 128, 255],
            3,
            "blendFuncSeparate 50% red over blue",
        )?;
        assert_eq!(res["noError"], true);
        Ok(())
    });

    suite.run("webgl1_indexed_drawing_element_array_buffer", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gl\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const gl = document.getElementById('gl').getContext('webgl');
            if (!gl) return { available: false };

            const vs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(vs, `
              attribute vec2 aPos;
              attribute vec3 aColor;
              varying vec3 vColor;
              void main() {
                vColor = aColor;
                gl_Position = vec4(aPos, 0.0, 1.0);
              }
            `);
            gl.compileShader(vs);

            const fs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(fs, `
              precision mediump float;
              varying vec3 vColor;
              void main() {
                gl_FragColor = vec4(vColor, 1.0);
              }
            `);
            gl.compileShader(fs);

            const prog = gl.createProgram();
            gl.attachShader(prog, vs);
            gl.attachShader(prog, fs);
            gl.linkProgram(prog);
            gl.useProgram(prog);

            // 4 interleaved vertices: (x, y, r, g, b) covering two separate quads via index buffer
            // Left quad (x: -1..0) = pure red; Right quad (x: 0..1) = pure green
            const verts = new Float32Array([
              // Left quad (indices 0..3): red
              -1, -1, 1, 0, 0,
               0, -1, 1, 0, 0,
               0,  1, 1, 0, 0,
              -1,  1, 1, 0, 0,
              // Right quad (indices 4..7): green
               0, -1, 0, 1, 0,
               1, -1, 0, 1, 0,
               1,  1, 0, 1, 0,
               0,  1, 0, 1, 0,
            ]);
            const indices = new Uint16Array([
              0, 1, 2, 0, 2, 3,
              4, 5, 6, 4, 6, 7,
            ]);

            const vbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, verts, gl.STATIC_DRAW);

            const ibo = gl.createBuffer();
            gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, ibo);
            gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, indices, gl.STATIC_DRAW);

            const stride = 5 * 4;
            const posLoc = gl.getAttribLocation(prog, 'aPos');
            const colLoc = gl.getAttribLocation(prog, 'aColor');
            gl.enableVertexAttribArray(posLoc);
            gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, stride, 0);
            gl.enableVertexAttribArray(colLoc);
            gl.vertexAttribPointer(colLoc, 3, gl.FLOAT, false, stride, 2 * 4);

            gl.viewport(0, 0, 64, 64);
            gl.clearColor(0, 0, 0, 1);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.drawElements(gl.TRIANGLES, 12, gl.UNSIGNED_SHORT, 0);

            const pxLeft = new Uint8Array(4);
            const pxRight = new Uint8Array(4);
            gl.readPixels(16, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxLeft);
            gl.readPixels(48, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pxRight);

            return {
              available: true,
              pxLeft: Array.from(pxLeft),
              pxRight: Array.from(pxRight),
              noError: gl.getError() === gl.NO_ERROR,
            };
            "#,
        )?;

        assert_eq!(res["available"], true);
        assert_rgba_near(&res["pxLeft"], [255, 0, 0, 255], 1, "indexed left quad (red)")?;
        assert_rgba_near(&res["pxRight"], [0, 255, 0, 255], 1, "indexed right quad (green)")?;
        assert_eq!(res["noError"], true);
        Ok(())
    });

    suite.run("webgl1_texture_2d_upload_and_fragment_sampler", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gl\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const gl = document.getElementById('gl').getContext('webgl');
            if (!gl) return { available: false };

            const vs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(vs, `
              attribute vec2 aPos;
              varying vec2 vUv;
              void main() {
                vUv = aPos * 0.5 + 0.5;
                gl_Position = vec4(aPos, 0.0, 1.0);
              }
            `);
            gl.compileShader(vs);

            const fs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(fs, `
              precision mediump float;
              uniform sampler2D uTex;
              varying vec2 vUv;
              void main() {
                gl_FragColor = texture2D(uTex, vUv);
              }
            `);
            gl.compileShader(fs);

            const prog = gl.createProgram();
            gl.attachShader(prog, vs);
            gl.attachShader(prog, fs);
            gl.linkProgram(prog);
            gl.useProgram(prog);

            // 2x2 RGBA texture:
            //   row 0 (v < 0.5): (0,0)=Red,  (1,0)=Green
            //   row 1 (v > 0.5): (0,1)=Blue, (1,1)=Yellow
            const tex = gl.createTexture();
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
            const texData = new Uint8Array([
              255,   0,   0, 255,    0, 255,   0, 255,
                0,   0, 255, 255,  255, 255,   0, 255,
            ]);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 2, 2, 0, gl.RGBA, gl.UNSIGNED_BYTE, texData);
            gl.uniform1i(gl.getUniformLocation(prog, 'uTex'), 0);

            const vbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
            const posLoc = gl.getAttribLocation(prog, 'aPos');
            gl.enableVertexAttribArray(posLoc);
            gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

            gl.viewport(0, 0, 64, 64);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            const readAt = (x, y) => {
              const p = new Uint8Array(4);
              gl.readPixels(x, y, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, p);
              return Array.from(p);
            };

            return {
              available: true,
              bl: readAt(16, 16), // u=0.25, v=0.25 -> Red
              br: readAt(48, 16), // u=0.75, v=0.25 -> Green
              tl: readAt(16, 48), // u=0.25, v=0.75 -> Blue
              tr: readAt(48, 48), // u=0.75, v=0.75 -> Yellow
              noError: gl.getError() === gl.NO_ERROR,
            };
            "#,
        )?;

        assert_eq!(res["available"], true);
        assert_rgba_near(&res["bl"], [255, 0, 0, 255], 1, "tex bottom-left (red)")?;
        assert_rgba_near(&res["br"], [0, 255, 0, 255], 1, "tex bottom-right (green)")?;
        assert_rgba_near(&res["tl"], [0, 0, 255, 255], 1, "tex top-left (blue)")?;
        assert_rgba_near(&res["tr"], [255, 255, 0, 255], 1, "tex top-right (yellow)")?;
        assert_eq!(res["noError"], true);
        Ok(())
    });

    suite.run("webgl1_offscreen_framebuffer_and_render_to_texture", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gl\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const gl = document.getElementById('gl').getContext('webgl');
            if (!gl) return { available: false };

            // 1. Create offscreen FBO with 32x32 RGBA color attachment texture
            const fboTex = gl.createTexture();
            gl.bindTexture(gl.TEXTURE_2D, fboTex);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 32, 32, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);

            const fbo = gl.createFramebuffer();
            gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
            gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, fboTex, 0);
            const fboComplete = gl.checkFramebufferStatus(gl.FRAMEBUFFER) === gl.FRAMEBUFFER_COMPLETE;

            // Render orange background + cyan center square into offscreen FBO
            gl.viewport(0, 0, 32, 32);
            gl.clearColor(1.0, 0.5, 0.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.enable(gl.SCISSOR_TEST);
            gl.scissor(8, 8, 16, 16);
            gl.clearColor(0.0, 1.0, 1.0, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.disable(gl.SCISSOR_TEST);

            const fboCorner = new Uint8Array(4);
            const fboCenter = new Uint8Array(4);
            gl.readPixels(2, 2, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, fboCorner);
            gl.readPixels(16, 16, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, fboCenter);

            // 2. Unbind FBO and sample fboTex onto the default 64x64 framebuffer
            gl.bindFramebuffer(gl.FRAMEBUFFER, null);
            const vs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(vs, `
              attribute vec2 aPos;
              varying vec2 vUv;
              void main() { vUv = aPos * 0.5 + 0.5; gl_Position = vec4(aPos, 0.0, 1.0); }
            `);
            gl.compileShader(vs);
            const fs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(fs, `
              precision mediump float;
              uniform sampler2D uTex;
              varying vec2 vUv;
              void main() { gl_FragColor = texture2D(uTex, vUv); }
            `);
            gl.compileShader(fs);
            const prog = gl.createProgram();
            gl.attachShader(prog, vs);
            gl.attachShader(prog, fs);
            gl.linkProgram(prog);
            gl.useProgram(prog);

            const vbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
            const posLoc = gl.getAttribLocation(prog, 'aPos');
            gl.enableVertexAttribArray(posLoc);
            gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, fboTex);
            gl.uniform1i(gl.getUniformLocation(prog, 'uTex'), 0);

            gl.viewport(0, 0, 64, 64);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            const screenCorner = new Uint8Array(4);
            const screenCenter = new Uint8Array(4);
            gl.readPixels(4, 4, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, screenCorner);
            gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, screenCenter);

            return {
              available: true,
              fboComplete,
              fboCorner: Array.from(fboCorner),
              fboCenter: Array.from(fboCenter),
              screenCorner: Array.from(screenCorner),
              screenCenter: Array.from(screenCenter),
              noError: gl.getError() === gl.NO_ERROR,
            };
            "#,
        )?;

        assert_eq!(res["available"], true);
        assert_eq!(res["fboComplete"], true);
        assert_rgba_near(&res["fboCorner"], [255, 128, 0, 255], 2, "offscreen FBO corner (orange)")?;
        assert_rgba_near(&res["fboCenter"], [0, 255, 255, 255], 1, "offscreen FBO center (cyan)")?;
        assert_rgba_near(&res["screenCorner"], [255, 128, 0, 255], 2, "render-to-texture corner")?;
        assert_rgba_near(&res["screenCenter"], [0, 255, 255, 255], 1, "render-to-texture center")?;
        assert_eq!(res["noError"], true);
        Ok(())
    });

    suite.run("webgl2_vao_glsl300es_ubo_instancing_and_rgba8_texture", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html><body><canvas id=\"gl2\" width=\"64\" height=\"64\"></canvas></body></html>",
        )?;

        let res = harness.eval_json(
            &view,
            r#"
            const canvas = document.getElementById('gl2');
            let creationError = null;
            canvas.addEventListener('webglcontextcreationerror', (ev) => {
              creationError = ev.statusMessage || 'webgl2 creation error';
            });
            const gl = canvas.getContext('webgl2');
            if (!gl) {
              return { available: false, creationError };
            }

            const version = gl.getParameter(gl.VERSION);
            const slVersion = gl.getParameter(gl.SHADING_LANGUAGE_VERSION);

            // 1. GLSL ES 3.00 (#version 300 es) + Uniform Buffer Object + drawArraysInstanced + VAO
            const vsSrc = `#version 300 es
              in vec2 aPos;
              layout(std140) uniform InstanceColors {
                vec4 uColors[2];
              };
              out vec4 vColor;
              void main() {
                // Instance 0: left half (x in -1..0), Instance 1: right half (x in 0..1)
                float xOffset = float(gl_InstanceID) * 1.0;
                gl_Position = vec4(aPos.x + xOffset, aPos.y, 0.0, 1.0);
                vColor = uColors[gl_InstanceID];
              }
            `;
            const fsSrc = `#version 300 es
              precision mediump float;
              in vec4 vColor;
              out vec4 fragColor;
              void main() {
                fragColor = vColor;
              }
            `;

            const vs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(vs, vsSrc);
            gl.compileShader(vs);
            const vsOk = gl.getShaderParameter(vs, gl.COMPILE_STATUS);
            const vsLog = vsOk ? '' : gl.getShaderInfoLog(vs);

            const fs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(fs, fsSrc);
            gl.compileShader(fs);
            const fsOk = gl.getShaderParameter(fs, gl.COMPILE_STATUS);
            const fsLog = fsOk ? '' : gl.getShaderInfoLog(fs);

            const prog = gl.createProgram();
            gl.attachShader(prog, vs);
            gl.attachShader(prog, fs);
            gl.linkProgram(prog);
            const linkOk = gl.getProgramParameter(prog, gl.LINK_STATUS);
            gl.useProgram(prog);

            // Bind VAO
            const vao = gl.createVertexArray();
            gl.bindVertexArray(vao);
            const vbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, vbo);
            // Unit half-width quad (-1..0, -1..1)
            gl.bufferData(
              gl.ARRAY_BUFFER,
              new Float32Array([-1, -1, 0, -1, -1, 1, 0, -1, 0, 1, -1, 1]),
              gl.STATIC_DRAW
            );
            const posLoc = gl.getAttribLocation(prog, 'aPos');
            gl.enableVertexAttribArray(posLoc);
            gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

            // Upload UBO with two vec4 colors: instance 0 = magenta, instance 1 = lime
            const ubo = gl.createBuffer();
            gl.bindBuffer(gl.UNIFORM_BUFFER, ubo);
            gl.bufferData(
              gl.UNIFORM_BUFFER,
              new Float32Array([
                1.0, 0.0, 1.0, 1.0,
                0.0, 1.0, 0.0, 1.0,
              ]),
              gl.STATIC_DRAW
            );
            const blockIdx = gl.getUniformBlockIndex(prog, 'InstanceColors');
            gl.uniformBlockBinding(prog, blockIdx, 0);
            gl.bindBufferBase(gl.UNIFORM_BUFFER, 0, ubo);

            gl.viewport(0, 0, 64, 64);
            gl.clearColor(0, 0, 0, 1);
            gl.clear(gl.COLOR_BUFFER_BIT);
            gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, 2);

            const inst0 = new Uint8Array(4);
            const inst1 = new Uint8Array(4);
            gl.readPixels(16, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, inst0);
            gl.readPixels(48, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, inst1);

            // 2. WebGL 2 sized internal format gl.RGBA8 texImage2D + GLSL ES 3.00 texture()
            const tVs = gl.createShader(gl.VERTEX_SHADER);
            gl.shaderSource(tVs, `#version 300 es
              in vec2 aPos;
              out vec2 vUv;
              void main() { vUv = aPos * 0.5 + 0.5; gl_Position = vec4(aPos, 0.0, 1.0); }
            `);
            gl.compileShader(tVs);
            const tFs = gl.createShader(gl.FRAGMENT_SHADER);
            gl.shaderSource(tFs, `#version 300 es
              precision mediump float;
              uniform sampler2D uTex;
              in vec2 vUv;
              out vec4 outColor;
              void main() { outColor = texture(uTex, vUv); }
            `);
            gl.compileShader(tFs);
            const tProg = gl.createProgram();
            gl.attachShader(tProg, tVs);
            gl.attachShader(tProg, tFs);
            gl.linkProgram(tProg);
            gl.useProgram(tProg);

            const tVao = gl.createVertexArray();
            gl.bindVertexArray(tVao);
            const tVbo = gl.createBuffer();
            gl.bindBuffer(gl.ARRAY_BUFFER, tVbo);
            gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
            const tPosLoc = gl.getAttribLocation(tProg, 'aPos');
            gl.enableVertexAttribArray(tPosLoc);
            gl.vertexAttribPointer(tPosLoc, 2, gl.FLOAT, false, 0, 0);

            const tex = gl.createTexture();
            gl.activeTexture(gl.TEXTURE0);
            gl.bindTexture(gl.TEXTURE_2D, tex);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
            gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
            gl.texImage2D(
              gl.TEXTURE_2D,
              0,
              gl.RGBA8,
              1,
              1,
              0,
              gl.RGBA,
              gl.UNSIGNED_BYTE,
              new Uint8Array([42, 168, 210, 255])
            );
            gl.uniform1i(gl.getUniformLocation(tProg, 'uTex'), 0);
            gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);

            const rgba8Px = new Uint8Array(4);
            gl.readPixels(32, 32, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, rgba8Px);

            return {
              available: true,
              version,
              slVersion,
              vsOk,
              vsLog,
              fsOk,
              fsLog,
              linkOk,
              inst0: Array.from(inst0),
              inst1: Array.from(inst1),
              rgba8Px: Array.from(rgba8Px),
              noError: gl.getError() === gl.NO_ERROR,
            };
            "#,
        )?;

        if res["available"] == true {
            eprintln!(
                "  [info] WebGL 2 ACTIVE: version=`{}`, sl=`{}`",
                res["version"].as_str().unwrap_or(""),
                res["slVersion"].as_str().unwrap_or("")
            );
            assert!(
                res["version"].as_str().unwrap_or("").contains("WebGL 2.0"),
                "Expected WebGL 2.0 version string, got {}",
                res["version"]
            );
            assert_eq!(res["vsOk"], true, "WebGL2 VS compile failed: {}", res["vsLog"]);
            assert_eq!(res["fsOk"], true, "WebGL2 FS compile failed: {}", res["fsLog"]);
            assert_eq!(res["linkOk"], true);
            assert_rgba_near(&res["inst0"], [255, 0, 255, 255], 1, "UBO instance 0 (magenta)")?;
            assert_rgba_near(&res["inst1"], [0, 255, 0, 255], 1, "UBO instance 1 (lime)")?;
            assert_rgba_near(&res["rgba8Px"], [42, 168, 210, 255], 1, "WebGL2 RGBA8 texture sample")?;
            assert_eq!(res["noError"], true);
        } else {
            eprintln!(
                "  [info] WebGL 2 unavailable in headless software GL (WebGL 1 only): {:?}",
                res["creationError"]
            );
        }
        Ok(())
    });

    suite.finish();
}
