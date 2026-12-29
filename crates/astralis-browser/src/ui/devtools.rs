//! Chrome DevTools-style built-in Developer Toolset for Astralis.
//!
//! Provides a dockable (Bottom / Right), resizable, theme-aware developer panel toggled via
//! `F12`, `Ctrl/Cmd+Shift+I`, `Ctrl/Cmd+Shift+J` (Console), or the toolbar `🛠` button:
//! 1. **Elements**: Collapsible live DOM tree, element highlight overlay & interactive picker,
//!    visual CSS Box Model diagram, Computed Styles filter, live inline style editor,
//!    and Attributes / OuterHTML inspector.
//! 2. **Console**: Lightweight idempotent page capture shim (`window.__astralisDevTools`)
//!    intercepting `console.*`, `window.onerror`, and `unhandledrejection`, level/text filters,
//!    and an interactive JavaScript REPL with `Up`/`Down` command history.
//! 3. **Network**: Unified view merging engine-observed navigations/blocks (`BrowserEngine`),
//!    page `fetch()`/`XMLHttpRequest` calls, and `performance.getEntriesByType('resource')`
//!    with status coloring, mini waterfall bars, filtering, and request detail view.
//! 4. **Application / Storage**: Live `localStorage` & `sessionStorage` viewer/editor,
//!    encrypted profile cookies for the current origin, and document/API capability metadata.
//! 5. **Performance & Memory**: Navigation Timing breakdown, DOM/resource statistics,
//!    JS heap & frame stats, Servo Memory Report trigger, and DOM/Style micro-benchmark.
//!
//! Also houses the Find-in-Page and View-Source JavaScript bridge builders and parsers.

use std::collections::HashSet;
use std::rc::Rc;
use std::time::{Duration, Instant};

use astralis_theme::ChromeColors;
use crossbeam_channel::{Receiver, Sender, unbounded};
use egui::{
    Align, Align2, Button, Color32, CornerRadius, FontId, Frame, Grid, Id, Key, Layout, Panel,
    Pos2, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, Ui, Vec2,
};
use serde::{Deserialize, Serialize};
use servo::{JSValue, LoadStatus, UserScript, WebViewId};
use url::Url;

use crate::engine::{BrowserEngine, EngineNetworkRecord, TabMetadata};
use crate::ui::icons::{self, Icon};

/// Polling interval for console logs, network activity, and element picker updates while open.
const DEVTOOLS_POLL_INTERVAL: Duration = Duration::from_millis(600);

/// Where the DevTools panel is docked inside the browser window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevToolsDock {
    #[default]
    Bottom,
    Right,
}

/// Active tab inside the DevTools panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DevToolsTab {
    #[default]
    Elements,
    Console,
    Network,
    Application,
    Performance,
}

/// Console log severity filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConsoleLevelFilter {
    #[default]
    All,
    Error,
    Warn,
    Info,
    Debug,
}

/// Network resource type filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetworkTypeFilter {
    #[default]
    All,
    Document,
    FetchXhr,
    Script,
    Stylesheet,
    Image,
    Blocked,
    Other,
}

/// Sub-tab inside the Application / Storage DevTools panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageSubTab {
    #[default]
    LocalStorage,
    SessionStorage,
    Cookies,
    Document,
}

// ---------------------------------------------------------------------------
// Structured Bridge Data Models (JSON-serialized between Servo JS & Rust UI)
// ---------------------------------------------------------------------------

/// Snapshot of a DOM element node in the Elements tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DomNodeSnapshot {
    pub path: String,
    pub tag: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub attrs: Vec<(String, String)>,
    #[serde(default)]
    pub text_preview: String,
    #[serde(default)]
    pub child_count: usize,
    #[serde(default)]
    pub children: Vec<DomNodeSnapshot>,
}

/// Numeric CSS box-model edges in CSS pixels.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BoxModelEdges {
    #[serde(default)]
    pub top: f32,
    #[serde(default)]
    pub right: f32,
    #[serde(default)]
    pub bottom: f32,
    #[serde(default)]
    pub left: f32,
}

/// Complete CSS box-model geometry for a selected DOM element.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BoxModelSnapshot {
    #[serde(default)]
    pub content_width: f32,
    #[serde(default)]
    pub content_height: f32,
    #[serde(default)]
    pub padding: BoxModelEdges,
    #[serde(default)]
    pub border: BoxModelEdges,
    #[serde(default)]
    pub margin: BoxModelEdges,
    #[serde(default)]
    pub box_sizing: String,
    #[serde(default)]
    pub display: String,
    #[serde(default)]
    pub position: String,
}

/// Detailed inspection result for the currently selected DOM element.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ElementInspection {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub attrs: Vec<(String, String)>,
    #[serde(default)]
    pub inline_style: String,
    #[serde(default)]
    pub outer_html: String,
    #[serde(default)]
    pub box_model: BoxModelSnapshot,
    #[serde(default)]
    pub computed_styles: Vec<(String, String)>,
}

/// Single console entry captured from `console.*`, `onerror`, `unhandledrejection`, or REPL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleEntry {
    #[serde(default)]
    pub id: u64,
    pub level: String,
    pub text: String,
    #[serde(default)]
    pub timestamp_ms: i64,
    #[serde(default)]
    pub source: String,
}

/// Evaluation result returned from the interactive Console JS REPL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ReplEvalResult {
    pub ok: bool,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub value_type: String,
    #[serde(default)]
    pub error: Option<String>,
}

/// Single network request entry from engine, `fetch`/`XHR`, or `PerformanceResourceTiming`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkEntry {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub status_text: String,
    #[serde(default)]
    pub resource_type: String,
    #[serde(default)]
    pub transfer_size: u64,
    #[serde(default)]
    pub duration_ms: f64,
    #[serde(default)]
    pub start_time_ms: f64,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub dns_ms: f64,
    #[serde(default)]
    pub connect_ms: f64,
    #[serde(default)]
    pub ttfb_ms: f64,
    #[serde(default)]
    pub download_ms: f64,
}

/// Poll payload returned by `build_poll_runtime_script`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimePollPayload {
    #[serde(default)]
    pub logs: Vec<ConsoleEntry>,
    #[serde(default)]
    pub network: Vec<NetworkEntry>,
    #[serde(default)]
    pub resources: Vec<NetworkEntry>,
    #[serde(default)]
    pub picked_path: Option<String>,
    #[serde(default)]
    pub picker_active: bool,
}

/// Document & Web API metadata shown in the Application tab.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DocumentMetadataSnapshot {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub origin: String,
    #[serde(default)]
    pub compat_mode: String,
    #[serde(default)]
    pub character_set: String,
    #[serde(default)]
    pub ready_state: String,
    #[serde(default)]
    pub referrer: String,
    #[serde(default)]
    pub cookie_enabled: bool,
    #[serde(default)]
    pub wasm_available: bool,
    #[serde(default)]
    pub webgl_available: bool,
    #[serde(default)]
    pub webgl2_available: bool,
    #[serde(default)]
    pub service_worker_available: bool,
}

/// Snapshot of `localStorage`, `sessionStorage`, and document metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StorageSnapshot {
    #[serde(default)]
    pub local_storage: Vec<(String, String)>,
    #[serde(default)]
    pub session_storage: Vec<(String, String)>,
    #[serde(default)]
    pub local_storage_error: Option<String>,
    #[serde(default)]
    pub session_storage_error: Option<String>,
    #[serde(default)]
    pub document: DocumentMetadataSnapshot,
}

/// Navigation timing, DOM metrics, JS heap, and frame stats for the Performance tab.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PerformanceSnapshot {
    #[serde(default)]
    pub dns_ms: f64,
    #[serde(default)]
    pub tcp_ms: f64,
    #[serde(default)]
    pub tls_ms: f64,
    #[serde(default)]
    pub ttfb_ms: f64,
    #[serde(default)]
    pub dom_interactive_ms: f64,
    #[serde(default)]
    pub dom_content_loaded_ms: f64,
    #[serde(default)]
    pub dom_complete_ms: f64,
    #[serde(default)]
    pub load_event_ms: f64,
    #[serde(default)]
    pub element_count: usize,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default)]
    pub script_count: usize,
    #[serde(default)]
    pub stylesheet_count: usize,
    #[serde(default)]
    pub image_count: usize,
    #[serde(default)]
    pub max_dom_depth: usize,
    #[serde(default)]
    pub js_heap_used_bytes: Option<u64>,
    #[serde(default)]
    pub js_heap_total_bytes: Option<u64>,
    #[serde(default)]
    pub js_heap_limit_bytes: Option<u64>,
    #[serde(default)]
    pub frame_ms: Option<f64>,
}

/// Result of running the quick DOM & style micro-benchmark in the active tab.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MicroBenchmarkResult {
    pub dom_create_ms: f64,
    pub style_recalc_ms: f64,
    pub query_selector_ms: f64,
    pub js_compute_ms: f64,
    pub total_ms: f64,
    pub nodes_tested: usize,
}

/// Result returned by Find-in-Page highlight and navigation scripts.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FindMatchResult {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub current: usize,
}

// ---------------------------------------------------------------------------
// JavaScript Bridge Payload Builders & Parsers
// ---------------------------------------------------------------------------

/// Lightweight, idempotent page capture shim (`window.__astralisDevTools`).
///
/// Safely wraps `console.*`, `window.onerror`, `unhandledrejection`, `window.fetch`, and
/// `XMLHttpRequest` into bounded ring buffers (max 500 entries each) and provides
/// element highlight overlay & interactive picker helpers.
pub fn devtools_capture_shim_script() -> &'static str {
    r##"(function() {
  "use strict";
  if (globalThis.__astralisDevTools && globalThis.__astralisDevTools.__installed) return;

  const MAX_LOGS = 500;
  const MAX_NET = 500;
  let nextLogId = 1;
  let nextNetId = 1;

  function safeFormatArg(val, depth) {
    if (depth > 3) return "[Object]";
    if (val === null) return "null";
    if (val === undefined) return "undefined";
    const t = typeof val;
    if (t === "string") return val;
    if (t === "number" || t === "boolean" || t === "bigint" || t === "symbol") return String(val);
    if (t === "function") return "[Function" + (val.name ? ": " + val.name : "") + "]";
    if (val instanceof Error) {
      return val.stack ? String(val.stack) : (val.name + ": " + val.message);
    }
    if (typeof Element !== "undefined" && val instanceof Element) {
      let s = "<" + val.tagName.toLowerCase();
      if (val.id) s += "#" + val.id;
      if (val.className && typeof val.className === "string") {
        const cls = val.className.trim().split(/\s+/).filter(Boolean).slice(0, 3).join(".");
        if (cls) s += "." + cls;
      }
      return s + ">";
    }
    try {
      const seen = new WeakSet();
      const json = JSON.stringify(val, function(_k, v) {
        if (typeof v === "bigint") return v.toString() + "n";
        if (typeof v === "object" && v !== null) {
          if (seen.has(v)) return "[Circular]";
          seen.add(v);
        }
        return v;
      });
      if (json && json.length > 600) return json.slice(0, 600) + "…";
      return json || String(val);
    } catch (_e) {
      try { return String(val); } catch (_e2) { return "[Unserializable]"; }
    }
  }

  const state = {
    __installed: true,
    logs: [],
    network: [],
    pickedPath: null,
    pickerActive: false,
    lastFrameMs: null,
    pushLog: function(level, args, source) {
      const parts = [];
      for (let i = 0; i < args.length; i++) {
        parts.push(safeFormatArg(args[i], 0));
      }
      state.logs.push({
        id: nextLogId++,
        level: level,
        text: parts.join(" "),
        timestampMs: Date.now(),
        source: source || ""
      });
      if (state.logs.length > MAX_LOGS) {
        state.logs.splice(0, state.logs.length - MAX_LOGS);
      }
    },
    pushNet: function(rec) {
      state.network.push(rec);
      if (state.network.length > MAX_NET) {
        state.network.splice(0, state.network.length - MAX_NET);
      }
    },
    clearLogs: function() { state.logs.length = 0; },
    clearNetwork: function() { state.network.length = 0; },
    resolvePath: function(path) {
      if (!document.documentElement) return null;
      if (!path || path === "0") return document.documentElement;
      const parts = String(path).split(".");
      let cur = document.documentElement;
      for (let i = 1; i < parts.length; i++) {
        const idx = parseInt(parts[i], 10);
        if (!cur || !cur.children || isNaN(idx) || idx < 0 || idx >= cur.children.length) {
          return null;
        }
        cur = cur.children[idx];
      }
      return cur;
    },
    pathForElement: function(el) {
      if (!el || !document.documentElement) return "0";
      if (el === document.documentElement) return "0";
      const indices = [];
      let cur = el;
      while (cur && cur !== document.documentElement && cur.parentElement) {
        const parent = cur.parentElement;
        let idx = -1;
        for (let i = 0; i < parent.children.length; i++) {
          if (parent.children[i] === cur) { idx = i; break; }
        }
        if (idx < 0) break;
        indices.push(idx);
        cur = parent;
      }
      indices.reverse();
      return "0" + (indices.length ? "." + indices.join(".") : "");
    },
    highlightElement: function(el) {
      let box = document.getElementById("__astralis_devtools_overlay");
      if (!el || el === document || !el.getBoundingClientRect) {
        if (box && box.parentNode) box.parentNode.removeChild(box);
        return;
      }
      const r = el.getBoundingClientRect();
      if (!box) {
        box = document.createElement("div");
        box.id = "__astralis_devtools_overlay";
        box.setAttribute("data-astralis-devtools", "1");
        box.style.cssText =
          "position:fixed;pointer-events:none;z-index:2147483647;" +
          "border:2px solid #6366f1;background:rgba(99,102,241,0.18);" +
          "box-sizing:border-box;transition:all 60ms ease;";
        const label = document.createElement("div");
        label.id = "__astralis_devtools_overlay_label";
        label.style.cssText =
          "position:absolute;left:0;top:-22px;background:#1e1b4b;color:#eef2ff;" +
          "font:11px/16px monospace;padding:2px 6px;border-radius:3px;white-space:nowrap;";
        box.appendChild(label);
        (document.documentElement || document.body).appendChild(box);
      }
      box.style.left = Math.round(r.left) + "px";
      box.style.top = Math.round(r.top) + "px";
      box.style.width = Math.max(2, Math.round(r.width)) + "px";
      box.style.height = Math.max(2, Math.round(r.height)) + "px";
      const lbl = document.getElementById("__astralis_devtools_overlay_label");
      if (lbl) {
        let tag = el.tagName ? el.tagName.toLowerCase() : "node";
        if (el.id) tag += "#" + el.id;
        lbl.textContent = tag + " " + Math.round(r.width) + "×" + Math.round(r.height);
        lbl.style.top = r.top < 24 ? (Math.round(r.height) + 2) + "px" : "-22px";
      }
    },
    setPicker: function(enabled) {
      state.pickerActive = !!enabled;
      if (state._pickerMove) {
        window.removeEventListener("mousemove", state._pickerMove, true);
        window.removeEventListener("click", state._pickerClick, true);
        state._pickerMove = null;
        state._pickerClick = null;
      }
      if (!enabled) {
        state.highlightElement(null);
        return;
      }
      state._pickerMove = function(ev) {
        const el = document.elementFromPoint(ev.clientX, ev.clientY);
        if (el && el.id !== "__astralis_devtools_overlay" && !el.closest("#__astralis_devtools_overlay")) {
          state.highlightElement(el);
        }
      };
      state._pickerClick = function(ev) {
        const el = document.elementFromPoint(ev.clientX, ev.clientY);
        if (el && el.id !== "__astralis_devtools_overlay") {
          ev.preventDefault();
          ev.stopPropagation();
          state.pickedPath = state.pathForElement(el);
          state.setPicker(false);
          state.highlightElement(el);
        }
      };
      window.addEventListener("mousemove", state._pickerMove, true);
      window.addEventListener("click", state._pickerClick, true);
    }
  };

  try {
    Object.defineProperty(globalThis, "__astralisDevTools", {
      value: state,
      configurable: true,
      writable: true,
      enumerable: false
    });
  } catch (_e) {
    globalThis.__astralisDevTools = state;
  }

  // Intercept console methods safely while forwarding to native implementations.
  if (typeof console !== "undefined") {
    ["log", "info", "warn", "error", "debug"].forEach(function(level) {
      const orig = typeof console[level] === "function" ? console[level].bind(console) : null;
      console[level] = function() {
        try { state.pushLog(level, arguments, ""); } catch (_e) {}
        if (orig) return orig.apply(console, arguments);
      };
    });
  }

  // Capture uncaught exceptions and unhandled promise rejections.
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("error", function(ev) {
      const src = ev.filename ? (ev.filename + ":" + (ev.lineno || 0)) : "";
      const msg = (ev.error && ev.error.stack) ? ev.error.stack : (ev.message || "Uncaught Error");
      state.pushLog("error", [msg], src);
    });
    window.addEventListener("unhandledrejection", function(ev) {
      state.pushLog("error", ["Unhandled Promise Rejection:", ev.reason], "promise");
    });
  }

  // Wrap fetch() transparently.
  if (typeof globalThis.fetch === "function") {
    const origFetch = globalThis.fetch.bind(globalThis);
    globalThis.fetch = function(input, init) {
      const reqUrl = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
      if (reqUrl.indexOf("astralis-rpc://") === 0) {
        return origFetch(input, init);
      }
      const method = (init && init.method) || (input && input.method) || "GET";
      const start = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
      const id = "fetch-" + (nextNetId++);
      return origFetch(input, init).then(function(resp) {
        const end = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        let size = 0;
        try {
          const cl = resp.headers && resp.headers.get ? resp.headers.get("content-length") : null;
          if (cl) size = parseInt(cl, 10) || 0;
        } catch (_e) {}
        state.pushNet({
          id: id,
          method: String(method).toUpperCase(),
          url: reqUrl,
          status: resp.status || 0,
          statusText: resp.statusText || "",
          resourceType: "fetch",
          transferSize: size,
          durationMs: Math.max(0, end - start),
          startTimeMs: start,
          source: "fetch",
          blocked: false
        });
        return resp;
      }, function(err) {
        const end = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        state.pushNet({
          id: id,
          method: String(method).toUpperCase(),
          url: reqUrl,
          status: 0,
          statusText: String(err || "Network Error"),
          resourceType: "fetch",
          transferSize: 0,
          durationMs: Math.max(0, end - start),
          startTimeMs: start,
          source: "fetch",
          blocked: true
        });
        throw err;
      });
    };
  }

  // Wrap XMLHttpRequest transparently.
  if (typeof XMLHttpRequest !== "undefined" && XMLHttpRequest.prototype) {
    const origOpen = XMLHttpRequest.prototype.open;
    const origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function(method, url) {
      this.__astralisNet = { method: String(method || "GET").toUpperCase(), url: String(url || "") };
      return origOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function() {
      const meta = this.__astralisNet;
      if (meta && meta.url.indexOf("astralis-rpc://") !== 0) {
        const start = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
        const id = "xhr-" + (nextNetId++);
        const xhr = this;
        const onDone = function() {
          const end = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
          let size = 0;
          try {
            if (typeof xhr.responseText === "string") size = xhr.responseText.length;
          } catch (_e) {}
          state.pushNet({
            id: id,
            method: meta.method,
            url: xhr.responseURL || meta.url,
            status: xhr.status || 0,
            statusText: xhr.statusText || "",
            resourceType: "xhr",
            transferSize: size,
            durationMs: Math.max(0, end - start),
            startTimeMs: start,
            source: "xhr",
            blocked: xhr.status === 0
          });
        };
        this.addEventListener("loadend", onDone, { once: true });
      }
      return origSend.apply(this, arguments);
    };
  }

  // Measure a single animation frame delta lazily for Performance panel stats.
  if (typeof requestAnimationFrame === "function") {
    let t0 = null;
    requestAnimationFrame(function(ts1) {
      t0 = ts1;
      requestAnimationFrame(function(ts2) {
        if (t0 !== null && ts2 >= t0) {
          state.lastFrameMs = Math.round((ts2 - t0) * 100) / 100;
        }
      });
    });
  }
})();"##
}

/// Returns the DevTools capture shim wrapped as a Servo [`UserScript`].
pub fn devtools_capture_user_script() -> UserScript {
    UserScript::new(devtools_capture_shim_script().to_string(), None)
}

/// Builds a JS script that serializes the live DOM tree starting at `document.documentElement`.
pub fn build_dom_tree_script(max_depth: usize, max_nodes: usize) -> String {
    format!(
        r#"(function() {{
  try {{
    const MAX_DEPTH = {max_depth};
    const MAX_NODES = {max_nodes};
    let count = 0;
    function walk(el, path, depth) {{
      if (!el || count >= MAX_NODES) return null;
      if (el.id === "__astralis_devtools_overlay") return null;
      count++;
      const attrs = [];
      if (el.attributes) {{
        for (let i = 0; i < el.attributes.length && i < 12; i++) {{
          const a = el.attributes[i];
          if (a.name !== "id" && a.name !== "class") {{
            attrs.push([a.name, String(a.value).slice(0, 80)]);
          }}
        }}
      }}
      let textPreview = "";
      for (let i = 0; i < el.childNodes.length; i++) {{
        const n = el.childNodes[i];
        if (n.nodeType === 3) {{
          const t = (n.nodeValue || "").replace(/\s+/g, " ").trim();
          if (t) {{
            textPreview = t.slice(0, 80);
            break;
          }}
        }}
      }}
      const classes = typeof el.className === "string"
        ? el.className.trim().split(/\s+/).filter(Boolean).slice(0, 8)
        : [];
      const children = [];
      const totalChildren = el.children ? el.children.length : 0;
      if (depth < MAX_DEPTH && el.children) {{
        for (let i = 0; i < el.children.length && count < MAX_NODES; i++) {{
          const child = el.children[i];
          if (child.id === "__astralis_devtools_overlay") continue;
          const sub = walk(child, path + "." + i, depth + 1);
          if (sub) children.push(sub);
        }}
      }}
      return {{
        path: path,
        tag: (el.tagName || "node").toLowerCase(),
        id: el.id || "",
        classes: classes,
        attrs: attrs,
        textPreview: textPreview,
        childCount: totalChildren,
        children: children
      }};
    }}
    const root = document.documentElement ? walk(document.documentElement, "0", 0) : null;
    return JSON.stringify(root);
  }} catch (e) {{
    return JSON.stringify({{ error: String(e) }});
  }}
}})();"#
    )
}

/// Builds a JS script that inspects computed styles, box model, attributes, and outerHTML
/// for the DOM element identified by child-index `path` and highlights it on the page.
pub fn build_inspect_element_script(path: &str, highlight: bool) -> String {
    let path_json = serde_json::to_string(path).unwrap_or_else(|_| "\"0\"".to_string());
    let hl = if highlight { "true" } else { "false" };
    format!(
        r#"(function() {{
  try {{
    function resolvePath(p) {{
      if (!document.documentElement) return null;
      if (!p || p === "0") return document.documentElement;
      const parts = String(p).split(".");
      let cur = document.documentElement;
      for (let i = 1; i < parts.length; i++) {{
        const idx = parseInt(parts[i], 10);
        if (!cur || !cur.children || isNaN(idx) || idx < 0 || idx >= cur.children.length) return null;
        cur = cur.children[idx];
      }}
      return cur;
    }}
    const path = {path_json};
    const el = resolvePath(path);
    if (!el) return JSON.stringify(null);
    if ({hl} && globalThis.__astralisDevTools && globalThis.__astralisDevTools.highlightElement) {{
      globalThis.__astralisDevTools.highlightElement(el);
    }}
    const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;
    const num = function(prop) {{
      if (!cs) return 0;
      const v = parseFloat(cs.getPropertyValue(prop));
      return isFinite(v) ? Math.round(v * 100) / 100 : 0;
    }};
    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : {{ width: 0, height: 0 }};
    const pad = {{ top: num("padding-top"), right: num("padding-right"), bottom: num("padding-bottom"), left: num("padding-left") }};
    const brd = {{ top: num("border-top-width"), right: num("border-right-width"), bottom: num("border-bottom-width"), left: num("border-left-width") }};
    const mgn = {{ top: num("margin-top"), right: num("margin-right"), bottom: num("margin-bottom"), left: num("margin-left") }};
    const contentW = Math.max(0, Math.round((rect.width - pad.left - pad.right - brd.left - brd.right) * 100) / 100);
    const contentH = Math.max(0, Math.round((rect.height - pad.top - pad.bottom - brd.top - brd.bottom) * 100) / 100);

    const computed = [];
    if (cs) {{
      for (let i = 0; i < cs.length; i++) {{
        const prop = cs[i];
        const val = cs.getPropertyValue(prop);
        if (val !== "") computed.push([prop, val]);
      }}
    }}
    const attrs = [];
    if (el.attributes) {{
      for (let i = 0; i < el.attributes.length; i++) {{
        attrs.push([el.attributes[i].name, el.attributes[i].value]);
      }}
    }}
    const classes = typeof el.className === "string"
      ? el.className.trim().split(/\s+/).filter(Boolean)
      : [];
    const outerHtml = String(el.outerHTML || "").slice(0, 4000);
    return JSON.stringify({{
      path: path,
      tag: (el.tagName || "node").toLowerCase(),
      id: el.id || "",
      classes: classes,
      attrs: attrs,
      inlineStyle: el.getAttribute ? (el.getAttribute("style") || "") : "",
      outerHtml: outerHtml,
      boxModel: {{
        contentWidth: contentW,
        contentHeight: contentH,
        padding: pad,
        border: brd,
        margin: mgn,
        boxSizing: cs ? cs.getPropertyValue("box-sizing") : "",
        display: cs ? cs.getPropertyValue("display") : "",
        position: cs ? cs.getPropertyValue("position") : ""
      }},
      computedStyles: computed
    }});
  }} catch (e) {{
    return JSON.stringify({{ error: String(e) }});
  }}
}})();"#
    )
}

/// Builds a JS script that live-applies a CSS inline style property on the element at `path`.
pub fn build_apply_inline_style_script(path: &str, property: &str, value: &str) -> String {
    let path_json = serde_json::to_string(path).unwrap_or_else(|_| "\"0\"".to_string());
    let prop_json = serde_json::to_string(property.trim()).unwrap_or_else(|_| "\"\"".to_string());
    let val_json = serde_json::to_string(value.trim()).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function() {{
  try {{
    const dt = globalThis.__astralisDevTools;
    const el = dt && dt.resolvePath ? dt.resolvePath({path_json}) : null;
    if (!el || !el.style) return JSON.stringify({{ ok: false, error: "Element not found" }});
    const prop = {prop_json};
    const val = {val_json};
    if (!prop) return JSON.stringify({{ ok: false, error: "Empty property" }});
    if (val === "") {{
      el.style.removeProperty(prop);
    }} else {{
      el.style.setProperty(prop, val);
    }}
    return JSON.stringify({{ ok: true }});
  }} catch (e) {{
    return JSON.stringify({{ ok: false, error: String(e) }});
  }}
}})();"#
    )
}

/// Builds a JS script to enable or disable the interactive element picker overlay.
pub fn build_toggle_picker_script(enable: bool) -> String {
    let flag = if enable { "true" } else { "false" };
    format!(
        "{}\n(function(){{ if (globalThis.__astralisDevTools) globalThis.__astralisDevTools.setPicker({flag}); }})();",
        devtools_capture_shim_script()
    )
}

/// Builds a JS script that clears any active element highlight overlay.
pub fn build_clear_highlight_script() -> String {
    r#"(function() {
  if (globalThis.__astralisDevTools && globalThis.__astralisDevTools.highlightElement) {
    globalThis.__astralisDevTools.highlightElement(null);
  }
  const box = document.getElementById("__astralis_devtools_overlay");
  if (box && box.parentNode) box.parentNode.removeChild(box);
})();"#
        .to_string()
}

/// Builds a JS script that ensures the capture shim is installed and polls captured console logs,
/// fetch/XHR entries, `performance.getEntriesByType('resource')`, and picked element path.
pub fn build_poll_runtime_script() -> String {
    format!(
        r#"{}
(function() {{
  try {{
    const dt = globalThis.__astralisDevTools || {{ logs: [], network: [], pickedPath: null, pickerActive: false }};
    const resources = [];
    if (typeof performance !== "undefined" && performance.getEntriesByType) {{
      const entries = performance.getEntriesByType("resource") || [];
      for (let i = 0; i < entries.length && i < 400; i++) {{
        const e = entries[i];
        const dns = Math.max(0, (e.domainLookupEnd || 0) - (e.domainLookupStart || 0));
        const conn = Math.max(0, (e.connectEnd || 0) - (e.connectStart || 0));
        const ttfb = e.requestStart > 0 && e.responseStart >= e.requestStart
          ? (e.responseStart - e.requestStart) : 0;
        const dl = e.responseStart > 0 && e.responseEnd >= e.responseStart
          ? (e.responseEnd - e.responseStart) : 0;
        resources.push({{
          id: "res-" + i,
          method: "GET",
          url: e.name || "",
          status: e.responseStatus || 200,
          statusText: "",
          resourceType: e.initiatorType || "other",
          transferSize: e.transferSize || e.decodedBodySize || 0,
          durationMs: Math.round((e.duration || 0) * 100) / 100,
          startTimeMs: Math.round((e.startTime || 0) * 100) / 100,
          source: "resource-timing",
          blocked: false,
          dnsMs: Math.round(dns * 100) / 100,
          connectMs: Math.round(conn * 100) / 100,
          ttfbMs: Math.round(ttfb * 100) / 100,
          downloadMs: Math.round(dl * 100) / 100
        }});
      }}
    }}
    const picked = dt.pickedPath || null;
    if (picked) dt.pickedPath = null;
    return JSON.stringify({{
      logs: dt.logs || [],
      network: dt.network || [],
      resources: resources,
      pickedPath: picked,
      pickerActive: !!dt.pickerActive
    }});
  }} catch (e) {{
    return JSON.stringify({{ logs: [], network: [], resources: [], pickedPath: null, pickerActive: false }});
  }}
}})();"#,
        devtools_capture_shim_script()
    )
}

/// Builds a JS script that evaluates a user REPL expression/statement and formats the result.
pub fn build_repl_eval_script(expr: &str) -> String {
    let code_json = serde_json::to_string(expr).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function() {{
  const code = {code_json};
  function formatVal(val) {{
    if (val === undefined) return ["undefined", "undefined"];
    if (val === null) return ["null", "null"];
    const t = typeof val;
    if (t === "string") return [JSON.stringify(val), "string"];
    if (t === "number" || t === "boolean" || t === "bigint" || t === "symbol") return [String(val), t];
    if (t === "function") return [val.toString().slice(0, 300), "function"];
    if (val instanceof Error) return [val.stack || (val.name + ": " + val.message), "error"];
    if (typeof Element !== "undefined" && val instanceof Element) {{
      return [String(val.outerHTML || ("<" + val.tagName.toLowerCase() + ">")).slice(0, 500), "element"];
    }}
    try {{
      const seen = new WeakSet();
      const pretty = JSON.stringify(val, function(_k, v) {{
        if (typeof v === "bigint") return v.toString() + "n";
        if (typeof v === "object" && v !== null) {{
          if (seen.has(v)) return "[Circular]";
          seen.add(v);
        }}
        return v;
      }}, 2);
      if (pretty && pretty.length > 2000) return [pretty.slice(0, 2000) + "\n…", "object"];
      return [pretty || String(val), Array.isArray(val) ? "array" : "object"];
    }} catch (_e) {{
      return [String(val), t];
    }}
  }}
  try {{
    let result;
    const trimmed = code.trim();
    if (trimmed.startsWith("{{") && trimmed.endsWith("}}")) {{
      try {{
        result = (0, eval)("(" + trimmed + ")");
      }} catch (_e) {{
        result = (0, eval)(code);
      }}
    }} else {{
      result = (0, eval)(code);
    }}
    const pair = formatVal(result);
    return JSON.stringify({{ ok: true, value: pair[0], valueType: pair[1], error: null }});
  }} catch (err) {{
    const msg = (err && err.stack) ? String(err.stack) : String(err);
    return JSON.stringify({{ ok: false, value: "", valueType: "error", error: msg }});
  }}
}})();"#
    )
}

/// Builds a JS script that reads `localStorage`, `sessionStorage`, and document capabilities.
pub fn build_storage_snapshot_script() -> String {
    r#"(function() {
  function readStore(getter) {
    try {
      const s = getter();
      const out = [];
      for (let i = 0; i < s.length && i < 250; i++) {
        const k = s.key(i);
        out.push([k, s.getItem(k) || ""]);
      }
      out.sort(function(a, b) { return a[0].localeCompare(b[0]); });
      return { items: out, error: null };
    } catch (e) {
      return { items: [], error: String(e) };
    }
  }
  const ls = readStore(function() { return window.localStorage; });
  const ss = readStore(function() { return window.sessionStorage; });
  let webgl = false;
  let webgl2 = false;
  try {
    const c = document.createElement("canvas");
    webgl = !!c.getContext("webgl");
    webgl2 = !!c.getContext("webgl2");
  } catch (_e) {}
  return JSON.stringify({
    localStorage: ls.items,
    sessionStorage: ss.items,
    localStorageError: ls.error,
    sessionStorageError: ss.error,
    document: {
      title: document.title || "",
      url: String(location.href || ""),
      origin: String(location.origin || ""),
      compatMode: document.compatMode || "",
      characterSet: document.characterSet || "",
      readyState: document.readyState || "",
      referrer: document.referrer || "",
      cookieEnabled: !!(typeof navigator !== "undefined" && navigator.cookieEnabled),
      wasmAvailable: typeof WebAssembly !== "undefined",
      webglAvailable: webgl,
      webgl2Available: webgl2,
      serviceWorkerAvailable: !!(typeof navigator !== "undefined" && "serviceWorker" in navigator)
    }
  });
})();"#
        .to_string()
}

/// Builds a JS script to set a key-value pair in `localStorage` or `sessionStorage`.
pub fn build_storage_set_script(is_session: bool, key: &str, value: &str) -> String {
    let store = if is_session { "sessionStorage" } else { "localStorage" };
    let k_json = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string());
    let v_json = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function() {{
  try {{
    window.{store}.setItem({k_json}, {v_json});
    return JSON.stringify({{ ok: true }});
  }} catch (e) {{
    return JSON.stringify({{ ok: false, error: String(e) }});
  }}
}})();"#
    )
}

/// Builds a JS script to delete a key from `localStorage` or `sessionStorage`.
pub fn build_storage_remove_script(is_session: bool, key: &str) -> String {
    let store = if is_session { "sessionStorage" } else { "localStorage" };
    let k_json = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function() {{
  try {{
    window.{store}.removeItem({k_json});
    return JSON.stringify({{ ok: true }});
  }} catch (e) {{
    return JSON.stringify({{ ok: false, error: String(e) }});
  }}
}})();"#
    )
}

/// Builds a JS script to clear `localStorage` or `sessionStorage`.
pub fn build_storage_clear_script(is_session: bool) -> String {
    let store = if is_session { "sessionStorage" } else { "localStorage" };
    format!(
        r#"(function() {{
  try {{
    window.{store}.clear();
    return JSON.stringify({{ ok: true }});
  }} catch (e) {{
    return JSON.stringify({{ ok: false, error: String(e) }});
  }}
}})();"#
    )
}

/// Builds a JS script collecting Navigation Timing, DOM metrics, JS heap, and frame time.
pub fn build_performance_snapshot_script() -> String {
    r#"(function() {
  try {
    let dns = 0, tcp = 0, tls = 0, ttfb = 0, domInteractive = 0, dcl = 0, domComplete = 0, loadEv = 0;
    const navEntries = (typeof performance !== "undefined" && performance.getEntriesByType)
      ? performance.getEntriesByType("navigation")
      : [];
    if (navEntries && navEntries.length > 0) {
      const n = navEntries[0];
      dns = Math.max(0, (n.domainLookupEnd || 0) - (n.domainLookupStart || 0));
      tcp = Math.max(0, (n.connectEnd || 0) - (n.connectStart || 0));
      tls = (n.secureConnectionStart > 0 && n.connectEnd >= n.secureConnectionStart)
        ? (n.connectEnd - n.secureConnectionStart) : 0;
      ttfb = Math.max(0, (n.responseStart || 0) - (n.requestStart || 0));
      domInteractive = Math.max(0, n.domInteractive || 0);
      dcl = Math.max(0, n.domContentLoadedEventEnd || 0);
      domComplete = Math.max(0, n.domComplete || 0);
      loadEv = Math.max(0, n.loadEventEnd || 0);
    } else if (typeof performance !== "undefined" && performance.timing) {
      const t = performance.timing;
      const base = t.navigationStart || 0;
      if (base > 0) {
        dns = Math.max(0, (t.domainLookupEnd || 0) - (t.domainLookupStart || 0));
        tcp = Math.max(0, (t.connectEnd || 0) - (t.connectStart || 0));
        ttfb = Math.max(0, (t.responseStart || 0) - (t.requestStart || 0));
        domInteractive = Math.max(0, (t.domInteractive || base) - base);
        dcl = Math.max(0, (t.domContentLoadedEventEnd || base) - base);
        domComplete = Math.max(0, (t.domComplete || base) - base);
        loadEv = Math.max(0, (t.loadEventEnd || base) - base);
      }
    }

    const elements = document.getElementsByTagName("*").length;
    let nodeCount = 0;
    let maxDepth = 0;
    function walkCount(node, depth) {
      if (!node || nodeCount > 25000) return;
      nodeCount++;
      if (depth > maxDepth) maxDepth = depth;
      const kids = node.childNodes;
      for (let i = 0; i < kids.length; i++) {
        walkCount(kids[i], depth + 1);
      }
    }
    if (document.documentElement) walkCount(document.documentElement, 1);

    const mem = (typeof performance !== "undefined" && performance.memory) ? performance.memory : null;
    const dt = globalThis.__astralisDevTools;
    const r2 = function(v) { return Math.round(v * 100) / 100; };
    return JSON.stringify({
      dnsMs: r2(dns),
      tcpMs: r2(tcp),
      tlsMs: r2(tls),
      ttfbMs: r2(ttfb),
      domInteractiveMs: r2(domInteractive),
      domContentLoadedMs: r2(dcl),
      domCompleteMs: r2(domComplete),
      loadEventMs: r2(loadEv),
      elementCount: elements,
      nodeCount: nodeCount,
      scriptCount: document.scripts ? document.scripts.length : 0,
      stylesheetCount: document.styleSheets ? document.styleSheets.length : 0,
      imageCount: document.images ? document.images.length : 0,
      maxDomDepth: maxDepth,
      jsHeapUsedBytes: mem ? mem.usedJSHeapSize : null,
      jsHeapTotalBytes: mem ? mem.totalJSHeapSize : null,
      jsHeapLimitBytes: mem ? mem.jsHeapSizeLimit : null,
      frameMs: (dt && typeof dt.lastFrameMs === "number") ? dt.lastFrameMs : null
    });
  } catch (e) {
    return JSON.stringify({ error: String(e) });
  }
})();"#
        .to_string()
}

/// Builds a non-destructive DOM, style-recalc, selector, and JS compute micro-benchmark script.
pub fn build_micro_benchmark_script() -> String {
    r#"(function() {
  try {
    const N = 250;
    const now = function() {
      return (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
    };
    const host = document.createElement("div");
    host.style.cssText = "position:fixed;left:-99999px;top:-99999px;width:400px;visibility:hidden;pointer-events:none;";
    const parent = document.body || document.documentElement;
    parent.appendChild(host);

    const t0 = now();
    const frag = document.createDocumentFragment();
    for (let i = 0; i < N; i++) {
      const item = document.createElement("div");
      item.className = "astralis-bench-item";
      item.style.padding = (i % 8) + "px";
      item.textContent = "node-" + i;
      frag.appendChild(item);
    }
    host.appendChild(frag);
    const t1 = now();

    let acc = 0;
    for (let i = 0; i < host.children.length; i++) {
      const cs = window.getComputedStyle(host.children[i]);
      acc += parseFloat(cs.paddingTop) || 0;
    }
    const t2 = now();

    for (let k = 0; k < 25; k++) {
      acc += host.querySelectorAll(".astralis-bench-item").length;
    }
    const t3 = now();

    let sum = acc;
    for (let i = 0; i < 50000; i++) {
      sum = (sum + (i * 31) % 97) | 0;
    }
    const t4 = now();

    if (host.parentNode) host.parentNode.removeChild(host);
    const r2 = function(v) { return Math.round(Math.max(0, v) * 100) / 100; };
    return JSON.stringify({
      domCreateMs: r2(t1 - t0),
      styleRecalcMs: r2(t2 - t1),
      querySelectorMs: r2(t3 - t2),
      jsComputeMs: r2(t4 - t3),
      totalMs: r2(t4 - t0),
      nodesTested: N,
      checksum: sum
    });
  } catch (e) {
    return JSON.stringify({ error: String(e) });
  }
})();"#
        .to_string()
}

/// Builds a JS script that highlights all occurrences of `query` in the page, scrolls to the
/// first match, and returns `{ total, current }` as JSON.
pub fn build_find_in_page_script(query: &str, case_sensitive: bool) -> String {
    let q_json = serde_json::to_string(query).unwrap_or_else(|_| "\"\"".to_string());
    let cs_flag = if case_sensitive { "true" } else { "false" };
    format!(
        r##"(function() {{
  try {{
    const prev = document.querySelectorAll("mark[data-astralis-find='1']");
    for (let i = 0; i < prev.length; i++) {{
      const m = prev[i];
      const p = m.parentNode;
      if (p) {{
        p.replaceChild(document.createTextNode(m.textContent || ""), m);
        p.normalize();
      }}
    }}
    const query = {q_json};
    const caseSensitive = {cs_flag};
    if (!query) {{
      globalThis.__astralisFind = {{ marks: [], idx: -1 }};
      return JSON.stringify({{ total: 0, current: 0 }});
    }}
    const needle = caseSensitive ? query : query.toLowerCase();
    const skip = {{ SCRIPT: 1, STYLE: 1, NOSCRIPT: 1, TEXTAREA: 1, INPUT: 1, TITLE: 1 }};
    const root = document.body || document.documentElement;
    if (!root) return JSON.stringify({{ total: 0, current: 0 }});

    const textNodes = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    let node;
    while ((node = walker.nextNode())) {{
      const parent = node.parentElement;
      if (!parent || skip[parent.tagName] || parent.closest("#__astralis_devtools_overlay")) continue;
      if (!node.nodeValue || !node.nodeValue.trim()) continue;
      textNodes.push(node);
    }}

    const marks = [];
    const MAX_MARKS = 1000;
    for (let i = 0; i < textNodes.length && marks.length < MAX_MARKS; i++) {{
      const tn = textNodes[i];
      const text = tn.nodeValue || "";
      const hay = caseSensitive ? text : text.toLowerCase();
      let start = 0;
      let pos = hay.indexOf(needle, start);
      if (pos === -1) continue;
      const frag = document.createDocumentFragment();
      while (pos !== -1 && marks.length < MAX_MARKS) {{
        if (pos > start) frag.appendChild(document.createTextNode(text.slice(start, pos)));
        const mark = document.createElement("mark");
        mark.setAttribute("data-astralis-find", "1");
        mark.style.cssText = "background:#fde047;color:#111827;border-radius:2px;padding:0 1px;";
        mark.textContent = text.slice(pos, pos + query.length);
        frag.appendChild(mark);
        marks.push(mark);
        start = pos + query.length;
        pos = hay.indexOf(needle, start);
      }}
      if (start < text.length) frag.appendChild(document.createTextNode(text.slice(start)));
      if (tn.parentNode) tn.parentNode.replaceChild(frag, tn);
    }}

    globalThis.__astralisFind = {{ marks: marks, idx: marks.length > 0 ? 0 : -1 }};
    if (marks.length > 0) {{
      marks[0].style.background = "#fb923c";
      marks[0].style.outline = "2px solid #ea580c";
      if (marks[0].scrollIntoView) marks[0].scrollIntoView({{ block: "center", behavior: "smooth" }});
    }}
    return JSON.stringify({{ total: marks.length, current: marks.length > 0 ? 1 : 0 }});
  }} catch (_e) {{
    return JSON.stringify({{ total: 0, current: 0 }});
  }}
}})();"##
    )
}

/// Builds a JS script that steps the active Find-in-Page highlight by `delta` (`+1` next, `-1` prev).
pub fn build_find_step_script(delta: i32) -> String {
    format!(
        r##"(function() {{
  try {{
    const st = globalThis.__astralisFind;
    if (!st || !st.marks || st.marks.length === 0) {{
      return JSON.stringify({{ total: 0, current: 0 }});
    }}
    const prev = st.marks[st.idx];
    if (prev) {{
      prev.style.background = "#fde047";
      prev.style.outline = "none";
    }}
    const n = st.marks.length;
    st.idx = ((st.idx + ({delta})) % n + n) % n;
    const cur = st.marks[st.idx];
    if (cur) {{
      cur.style.background = "#fb923c";
      cur.style.outline = "2px solid #ea580c";
      if (cur.scrollIntoView) cur.scrollIntoView({{ block: "center", behavior: "smooth" }});
    }}
    return JSON.stringify({{ total: n, current: st.idx + 1 }});
  }} catch (_e) {{
    return JSON.stringify({{ total: 0, current: 0 }});
  }}
}})();"##
    )
}

/// Builds a JS script that cleanly unwraps all Find-in-Page highlight `<mark>` elements.
pub fn build_find_clear_script() -> String {
    r#"(function() {
  try {
    const prev = document.querySelectorAll("mark[data-astralis-find='1']");
    for (let i = 0; i < prev.length; i++) {
      const m = prev[i];
      const p = m.parentNode;
      if (p) {
        p.replaceChild(document.createTextNode(m.textContent || ""), m);
        p.normalize();
      }
    }
    globalThis.__astralisFind = { marks: [], idx: -1 };
  } catch (_e) {}
})();"#
        .to_string()
}

/// Builds a JS script that extracts the active page's URL and full HTML source for View Source.
pub fn build_page_source_script() -> String {
    r#"(function() {
  try {
    let dt = "";
    if (document.doctype && document.doctype.name) {
      dt = "<!DOCTYPE " + document.doctype.name + ">\n";
    }
    const html = dt + (document.documentElement ? document.documentElement.outerHTML : "");
    return JSON.stringify({ url: String(location.href || ""), html: html });
  } catch (e) {
    return JSON.stringify({ url: String(location.href || ""), html: "<!-- Failed to read source: " + String(e) + " -->" });
  }
})();"#
        .to_string()
}

/// Builds a JS script for Save Page As (`Ctrl/Cmd+S`) that detects non-HTML documents wrapped
/// by Servo's built-in viewers (e.g., `application/json` / `+json` via `#raw-view` in
/// `json-viewer.html`, or `text/plain` / `text/csv` wrapped in a single `<pre>`) and extracts
/// the raw text content and appropriate file extension instead of saving viewer HTML.
pub fn build_save_page_script() -> String {
    r#"(function() {
  try {
    const url = String(location.href || "");
    const ctRaw = String(document.contentType || "");
    const ct = ctRaw.split(";")[0].trim().toLowerCase();
    if (ct === "application/json" || ct === "text/json" || ct.endsWith("+json")) {
      const rawView = document.getElementById("raw-view");
      if (rawView) {
        return JSON.stringify({
          url: url,
          content: rawView.textContent || "",
          contentType: ct,
          extension: "json",
          isRawDownload: true
        });
      }
      if (document.body && document.body.children.length === 1 && document.body.children[0].tagName === "PRE") {
        return JSON.stringify({
          url: url,
          content: document.body.children[0].textContent || "",
          contentType: ct,
          extension: "json",
          isRawDownload: true
        });
      }
    }
    if (ct === "text/plain" || ct === "text/csv" || ct === "application/csv") {
      const ext = ct.indexOf("csv") !== -1 ? "csv" : "txt";
      if (document.body && document.body.children.length === 1 && document.body.children[0].tagName === "PRE") {
        return JSON.stringify({
          url: url,
          content: document.body.children[0].textContent || "",
          contentType: ct,
          extension: ext,
          isRawDownload: true
        });
      }
    }
    let dt = "";
    if (document.doctype && document.doctype.name) {
      dt = "<!DOCTYPE " + document.doctype.name + ">\n";
    }
    const html = dt + (document.documentElement ? document.documentElement.outerHTML : "");
    return JSON.stringify({
      url: url,
      content: html,
      contentType: ct || "text/html",
      extension: "html",
      isRawDownload: false
    });
  } catch (e) {
    return JSON.stringify({
      url: String(location.href || ""),
      content: "<!-- Failed to read source: " + String(e) + " -->",
      contentType: "text/html",
      extension: "html",
      isRawDownload: false
    });
  }
})();"#
        .to_string()
}

/// Builds a JS script that resolves the DOM element at viewport CSS coordinates `(css_x, css_y)`,
/// highlights it on the page, and returns its dot-separated child-index path as JSON.
pub fn build_element_path_at_point_script(css_x: f32, css_y: f32) -> String {
    let x = if css_x.is_finite() { css_x } else { 0.0 };
    let y = if css_y.is_finite() { css_y } else { 0.0 };
    format!(
        r#"{}
(function() {{
  try {{
    function pathFor(el) {{
      if (globalThis.__astralisDevTools && globalThis.__astralisDevTools.pathForElement) {{
        return globalThis.__astralisDevTools.pathForElement(el);
      }}
      if (!el || !document.documentElement || el === document.documentElement) return "0";
      const indices = [];
      let cur = el;
      while (cur && cur !== document.documentElement && cur.parentElement) {{
        const parent = cur.parentElement;
        let idx = -1;
        for (let i = 0; i < parent.children.length; i++) {{
          if (parent.children[i] === cur) {{ idx = i; break; }}
        }}
        if (idx < 0) break;
        indices.push(idx);
        cur = parent;
      }}
      indices.reverse();
      return "0" + (indices.length ? "." + indices.join(".") : "");
    }}
    const overlay = document.getElementById("__astralis_devtools_overlay");
    let prevDisplay = null;
    if (overlay) {{
      prevDisplay = overlay.style.display;
      overlay.style.display = "none";
    }}
    const el = document.elementFromPoint({x:.2}, {y:.2}) || document.body || document.documentElement;
    if (overlay) {{
      overlay.style.display = prevDisplay || "";
    }}
    if (!el) return JSON.stringify({{ path: null }});
    const path = pathFor(el);
    if (globalThis.__astralisDevTools && globalThis.__astralisDevTools.highlightElement) {{
      globalThis.__astralisDevTools.highlightElement(el);
    }}
    return JSON.stringify({{ path: path }});
  }} catch (_e) {{
    return JSON.stringify({{ path: null }});
  }}
}})();"#,
        devtools_capture_shim_script()
    )
}

// ---------------------------------------------------------------------------
// JSON Response Parsers
// ---------------------------------------------------------------------------

fn extract_json_string(val: &JSValue) -> Option<&str> {
    match val {
        JSValue::String(s) => Some(s.as_str()),
        _ => None,
    }
}

/// Parses a DOM tree snapshot returned by [`build_dom_tree_script`].
pub fn parse_dom_tree_json(json: &str) -> Option<DomNodeSnapshot> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    if val.is_null() || val.get("error").is_some() {
        return None;
    }
    serde_json::from_value(val).ok()
}

/// Parses an element inspection payload returned by [`build_inspect_element_script`].
pub fn parse_element_inspection_json(json: &str) -> Option<ElementInspection> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    if val.is_null() || val.get("error").is_some() {
        return None;
    }
    serde_json::from_value(val).ok()
}

/// Parses a runtime poll payload (console logs, page fetch/XHR, resource timing, picked element).
pub fn parse_runtime_poll_json(json: &str) -> Option<RuntimePollPayload> {
    serde_json::from_str(json).ok()
}

/// Parses a Console REPL evaluation result JSON payload.
pub fn parse_repl_eval_json(json: &str) -> Option<ReplEvalResult> {
    serde_json::from_str(json).ok()
}

/// Parses a Storage & Document metadata JSON payload.
pub fn parse_storage_snapshot_json(json: &str) -> Option<StorageSnapshot> {
    serde_json::from_str(json).ok()
}

/// Parses a Performance & DOM metrics JSON payload.
pub fn parse_performance_snapshot_json(json: &str) -> Option<PerformanceSnapshot> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    if val.get("error").is_some() {
        return None;
    }
    serde_json::from_value(val).ok()
}

/// Parses a DOM/Style micro-benchmark result JSON payload.
pub fn parse_micro_benchmark_json(json: &str) -> Option<MicroBenchmarkResult> {
    let val: serde_json::Value = serde_json::from_str(json).ok()?;
    if val.get("error").is_some() {
        return None;
    }
    serde_json::from_value(val).ok()
}

/// Parses a Find-in-Page [`JSValue`] response into [`FindMatchResult`].
pub fn parse_find_result(val: &JSValue) -> Option<FindMatchResult> {
    let s = extract_json_string(val)?;
    serde_json::from_str(s).ok()
}

/// Parses a View Page Source [`JSValue`] response into `(url, html)`.
pub fn parse_page_source_result(val: &JSValue) -> Option<(String, String)> {
    #[derive(Deserialize)]
    struct RawSource {
        url: String,
        html: String,
    }
    let s = extract_json_string(val)?;
    let parsed: RawSource = serde_json::from_str(s).ok()?;
    Some((parsed.url, parsed.html))
}

/// Extracted document snapshot returned by [`build_save_page_script`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavePageSnapshot {
    pub url: String,
    pub content: String,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub extension: String,
    #[serde(default)]
    pub is_raw_download: bool,
}

/// Parses a Save Page As [`JSValue`] response returned by [`build_save_page_script`].
pub fn parse_save_page_result(val: &JSValue) -> Option<SavePageSnapshot> {
    let s = extract_json_string(val)?;
    serde_json::from_str(s).ok()
}

/// Parses an element-at-point JSON payload returned by [`build_element_path_at_point_script`].
pub fn parse_element_path_json(json: &str) -> Option<String> {
    #[derive(Deserialize)]
    struct RawPath {
        path: Option<String>,
    }
    let parsed: RawPath = serde_json::from_str(json).ok()?;
    parsed.path.filter(|p| !p.trim().is_empty())
}

/// Merges `BrowserEngine`-observed requests with page-level `fetch`/`XHR` and
/// `PerformanceResourceTiming` entries into a deduplicated, chronologically ordered list.
pub fn merge_network_entries(
    engine_records: &[EngineNetworkRecord],
    page_net: &[NetworkEntry],
    resource_timing: &[NetworkEntry],
) -> Vec<NetworkEntry> {
    let mut out = Vec::with_capacity(engine_records.len() + page_net.len() + resource_timing.len());
    let mut seen_urls: HashSet<String> = HashSet::new();

    for (idx, rec) in engine_records.iter().enumerate() {
        if rec.blocked || rec.resource_type == "document" || rec.status.contains("upgraded") {
            let status_code = if rec.blocked {
                403
            } else if rec.status.contains("redirect") || rec.status.contains("upgraded") {
                307
            } else {
                200
            };
            seen_urls.insert(format!("{}|{}|{}", rec.method, rec.url, rec.blocked));
            out.push(NetworkEntry {
                id: format!("eng-{idx}"),
                method: rec.method.clone(),
                url: rec.url.clone(),
                status: status_code,
                status_text: rec.status.clone(),
                resource_type: rec.resource_type.clone(),
                transfer_size: 0,
                duration_ms: 0.0,
                start_time_ms: idx as f64,
                source: "engine".to_string(),
                blocked: rec.blocked,
                dns_ms: 0.0,
                connect_ms: 0.0,
                ttfb_ms: 0.0,
                download_ms: 0.0,
            });
        }
    }

    for entry in page_net {
        seen_urls.insert(format!("{}|{}|{}", entry.method, entry.url, entry.blocked));
        out.push(entry.clone());
    }

    for res in resource_timing {
        let key = format!("GET|{}|false", res.url);
        if !seen_urls.contains(&key) {
            out.push(res.clone());
        }
    }

    out.sort_by(|a, b| {
        a.start_time_ms
            .partial_cmp(&b.start_time_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// Formats a byte count into human-readable `B` / `KiB` / `MiB`.
pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Shortens a URL to its path/filename for compact display in the Network table.
pub fn short_url_name(raw: &str) -> String {
    if let Ok(u) = Url::parse(raw) {
        let path = u.path();
        if let Some(last) = path.rsplit('/').find(|seg| !seg.is_empty()) {
            if let Some(q) = u.query() {
                let compact_q: String = q.chars().take(24).collect();
                return format!("{last}?{compact_q}");
            }
            return last.to_string();
        }
        return u.host_str().unwrap_or(raw).to_string();
    }
    raw.chars().take(40).collect()
}

// ---------------------------------------------------------------------------
// Async Event Channel & DevToolsPanel State
// ---------------------------------------------------------------------------

enum DevToolsEvent {
    DomTree(Option<DomNodeSnapshot>),
    ElementInspected(Option<ElementInspection>),
    PickedAtPoint(String),
    RuntimePolled(RuntimePollPayload),
    ReplResult {
        expr: String,
        result: ReplEvalResult,
    },
    StorageLoaded(StorageSnapshot),
    PerformanceLoaded(PerformanceSnapshot),
    BenchmarkFinished(MicroBenchmarkResult),
    StatusMessage(String),
}

/// Key computed CSS properties prioritized when "Key Properties" mode is active.
const KEY_STYLE_PROPS: &[&str] = &[
    "display",
    "position",
    "box-sizing",
    "width",
    "height",
    "min-width",
    "max-width",
    "min-height",
    "max-height",
    "margin-top",
    "margin-right",
    "margin-bottom",
    "margin-left",
    "padding-top",
    "padding-right",
    "padding-bottom",
    "padding-left",
    "border-top-width",
    "border-right-width",
    "border-bottom-width",
    "border-left-width",
    "color",
    "background-color",
    "font-family",
    "font-size",
    "font-weight",
    "line-height",
    "flex-direction",
    "justify-content",
    "align-items",
    "grid-template-columns",
    "grid-template-rows",
    "gap",
    "overflow-x",
    "overflow-y",
    "opacity",
    "z-index",
    "transform",
];

/// Complete Chrome DevTools-style developer panel state owned by [`super::chrome::BrowserChrome`].
pub struct DevToolsPanel {
    pub open: bool,
    pub dock: DevToolsDock,
    pub active_tab: DevToolsTab,
    pub focus_repl_requested: bool,

    tx: Sender<DevToolsEvent>,
    rx: Receiver<DevToolsEvent>,
    last_tab_id: Option<WebViewId>,
    last_url: Option<String>,
    last_load_status: Option<LoadStatus>,
    last_poll: Instant,

    // Elements state
    dom_tree: Option<DomNodeSnapshot>,
    dom_filter: String,
    selected_path: Option<String>,
    pending_reveal_path: Option<String>,
    inspected: Option<ElementInspection>,
    picker_active: bool,
    style_filter: String,
    show_all_computed_styles: bool,
    inline_prop_input: String,
    inline_val_input: String,

    // Console state
    page_logs: Vec<ConsoleEntry>,
    repl_logs: Vec<ConsoleEntry>,
    console_level_filter: ConsoleLevelFilter,
    console_text_filter: String,
    repl_input: String,
    repl_history: Vec<String>,
    repl_history_cursor: Option<usize>,

    // Network state
    page_network: Vec<NetworkEntry>,
    resource_timing: Vec<NetworkEntry>,
    network_type_filter: NetworkTypeFilter,
    network_text_filter: String,
    selected_network_id: Option<String>,

    // Application / Storage state
    storage_sub_tab: StorageSubTab,
    storage_snapshot: StorageSnapshot,
    new_storage_key: String,
    new_storage_val: String,
    show_all_profile_cookies: bool,

    // Performance state
    perf_snapshot: PerformanceSnapshot,
    benchmark_result: Option<MicroBenchmarkResult>,

    status_banner: Option<String>,
}

impl Default for DevToolsPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl DevToolsPanel {
    pub fn new() -> Self {
        let (tx, rx) = unbounded();
        Self {
            open: false,
            dock: DevToolsDock::Bottom,
            active_tab: DevToolsTab::Elements,
            focus_repl_requested: false,
            tx,
            rx,
            last_tab_id: None,
            last_url: None,
            last_load_status: None,
            last_poll: Instant::now() - DEVTOOLS_POLL_INTERVAL,
            dom_tree: None,
            dom_filter: String::new(),
            selected_path: None,
            pending_reveal_path: None,
            inspected: None,
            picker_active: false,
            style_filter: String::new(),
            show_all_computed_styles: false,
            inline_prop_input: String::new(),
            inline_val_input: String::new(),
            page_logs: Vec::new(),
            repl_logs: Vec::new(),
            console_level_filter: ConsoleLevelFilter::All,
            console_text_filter: String::new(),
            repl_input: String::new(),
            repl_history: Vec::new(),
            repl_history_cursor: None,
            page_network: Vec::new(),
            resource_timing: Vec::new(),
            network_type_filter: NetworkTypeFilter::All,
            network_text_filter: String::new(),
            selected_network_id: None,
            storage_sub_tab: StorageSubTab::LocalStorage,
            storage_snapshot: StorageSnapshot::default(),
            new_storage_key: String::new(),
            new_storage_val: String::new(),
            show_all_profile_cookies: false,
            perf_snapshot: PerformanceSnapshot::default(),
            benchmark_result: None,
            status_banner: None,
        }
    }

    /// Returns `true` if async JS evaluation results are queued for processing.
    pub fn has_pending_events(&self) -> bool {
        !self.rx.is_empty()
    }

    /// Toggles DevTools visibility (`F12` / `Ctrl/Cmd+Shift+I`).
    pub fn toggle(&mut self) {
        self.open = !self.open;
        if self.open {
            self.last_poll = Instant::now() - DEVTOOLS_POLL_INTERVAL;
            self.last_tab_id = None;
        }
    }

    /// Opens DevTools directly on the Console tab and focuses the REPL (`Ctrl/Cmd+Shift+J`).
    pub fn open_console(&mut self) {
        if self.open && self.active_tab == DevToolsTab::Console {
            self.open = false;
        } else {
            self.open = true;
            self.active_tab = DevToolsTab::Console;
            self.focus_repl_requested = true;
            self.last_poll = Instant::now() - DEVTOOLS_POLL_INTERVAL;
            self.last_tab_id = None;
        }
    }

    /// Opens DevTools on the Elements tab and selects/highlights the DOM element at viewport
    /// CSS coordinates `(css_x, css_y)` (triggered by the right-click "Inspect" menu action).
    pub fn inspect_at_point(&mut self, engine: &BrowserEngine, css_x: f32, css_y: f32) {
        let active_meta = engine.active_tab_metadata();
        let cur_tab = active_meta.as_ref().map(|m| m.id);
        let cur_url = active_meta
            .as_ref()
            .and_then(|m| m.url.as_ref())
            .map(|u| u.as_str().to_string());
        let cur_status = active_meta.as_ref().map(|m| m.load_status);

        if cur_tab != self.last_tab_id || cur_url != self.last_url {
            self.dom_tree = None;
            self.inspected = None;
            self.repl_logs.clear();
        }
        // Sync tab/URL immediately so opening DevTools from a closed state does not
        // trigger the `tab_or_url_changed` reset in `render()` and wipe `selected_path`.
        self.last_tab_id = cur_tab;
        self.last_url = cur_url;
        self.last_load_status = cur_status;
        self.open = true;
        self.active_tab = DevToolsTab::Elements;
        self.picker_active = false;
        self.last_poll = Instant::now() - DEVTOOLS_POLL_INTERVAL;

        if let Some(wv) = engine.active_webview() {
            let tx = self.tx.clone();
            engine.eval_js_with_ui_notify(
                &wv,
                build_element_path_at_point_script(css_x, css_y),
                move |res| {
                    let path = res
                        .ok()
                        .and_then(|val| {
                            extract_json_string(&val).and_then(parse_element_path_json)
                        })
                        .unwrap_or_else(|| "0".to_string());
                    let _ = tx.send(DevToolsEvent::PickedAtPoint(path));
                },
            );
        }
    }

    /// Renders the DevTools panel (bottom or right) when `self.open == true`.
    pub fn render(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        request_view_source: &mut bool,
    ) {
        self.drain_events(engine);

        if !self.open {
            return;
        }

        // Auto-refresh when switching tabs, navigating, or finishing page load.
        let cur_tab = active_meta.map(|m| m.id);
        let cur_url = active_meta
            .and_then(|m| m.url.as_ref())
            .map(|u| u.as_str().to_string());
        let cur_status = active_meta.map(|m| m.load_status);
        let tab_or_url_changed = cur_tab != self.last_tab_id || cur_url != self.last_url;
        let just_finished_load =
            cur_status == Some(LoadStatus::Complete) && self.last_load_status != cur_status;

        if tab_or_url_changed {
            self.last_tab_id = cur_tab;
            self.last_url = cur_url;
            self.selected_path = None;
            self.pending_reveal_path = None;
            self.inspected = None;
            self.picker_active = false;
            self.repl_logs.clear();
            self.refresh_active_tab(engine);
        } else if just_finished_load {
            self.refresh_active_tab(engine);
        }
        self.last_load_status = cur_status;

        // Gentle background poll for live console logs, network requests, and picker selection.
        if self.last_poll.elapsed() >= DEVTOOLS_POLL_INTERVAL {
            self.last_poll = Instant::now();
            self.poll_runtime(engine);
        }

        let frame = Frame::default()
            .fill(colors.panel_bg)
            .stroke(Stroke::new(1.0, colors.border))
            .inner_margin(egui::Margin::same(8));

        match self.dock {
            DevToolsDock::Bottom => {
                Panel::bottom("astralis_devtools_bottom")
                    .resizable(true)
                    .default_size(290.0)
                    .min_size(170.0)
                    .max_size(640.0)
                    .frame(frame)
                    .show(ui, |ui| {
                        self.render_inner(ui, engine, active_meta, colors, request_view_source);
                    });
            }
            DevToolsDock::Right => {
                Panel::right("astralis_devtools_right")
                    .resizable(true)
                    .default_size(450.0)
                    .min_size(310.0)
                    .max_size(820.0)
                    .frame(frame)
                    .show(ui, |ui| {
                        self.render_inner(ui, engine, active_meta, colors, request_view_source);
                    });
            }
        }
    }

    fn drain_events(&mut self, engine: &Rc<BrowserEngine>) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                DevToolsEvent::DomTree(tree) => {
                    self.dom_tree = tree;
                    if self.selected_path.is_none()
                        && let Some(ref root) = self.dom_tree
                    {
                        self.selected_path = Some(root.path.clone());
                        self.request_inspect_element(engine, &root.path, false);
                    }
                }
                DevToolsEvent::ElementInspected(info) => {
                    self.inspected = info;
                }
                DevToolsEvent::PickedAtPoint(path) => {
                    self.selected_path = Some(path.clone());
                    self.pending_reveal_path = Some(path.clone());
                    self.active_tab = DevToolsTab::Elements;
                    self.request_dom_tree(engine);
                    self.request_inspect_element(engine, &path, true);
                }
                DevToolsEvent::RuntimePolled(payload) => {
                    self.page_logs = payload.logs;
                    self.page_network = payload.network;
                    self.resource_timing = payload.resources;
                    self.picker_active = payload.picker_active;
                    if let Some(picked) = payload.picked_path {
                        self.selected_path = Some(picked.clone());
                        self.pending_reveal_path = Some(picked.clone());
                        self.active_tab = DevToolsTab::Elements;
                        self.request_dom_tree(engine);
                        self.request_inspect_element(engine, &picked, true);
                    }
                }
                DevToolsEvent::ReplResult { expr, result } => {
                    let now_ms = time::OffsetDateTime::now_utc().unix_timestamp() * 1000;
                    self.repl_logs.push(ConsoleEntry {
                        id: 0,
                        level: "repl-in".to_string(),
                        text: format!("> {expr}"),
                        timestamp_ms: now_ms,
                        source: "REPL".to_string(),
                    });
                    if result.ok {
                        self.repl_logs.push(ConsoleEntry {
                            id: 0,
                            level: "repl-out".to_string(),
                            text: format!("<= ({}) {}", result.value_type, result.value),
                            timestamp_ms: now_ms,
                            source: "REPL".to_string(),
                        });
                    } else {
                        self.repl_logs.push(ConsoleEntry {
                            id: 0,
                            level: "error".to_string(),
                            text: format!(
                                "Error: {}",
                                result.error.unwrap_or_else(|| "Evaluation error".to_string())
                            ),
                            timestamp_ms: now_ms,
                            source: "REPL".to_string(),
                        });
                    }
                    self.poll_runtime(engine);
                }
                DevToolsEvent::StorageLoaded(snap) => {
                    self.storage_snapshot = snap;
                }
                DevToolsEvent::PerformanceLoaded(snap) => {
                    self.perf_snapshot = snap;
                }
                DevToolsEvent::BenchmarkFinished(res) => {
                    self.benchmark_result = Some(res);
                }
                DevToolsEvent::StatusMessage(msg) => {
                    self.status_banner = Some(msg);
                }
            }
        }
    }

    fn refresh_active_tab(&mut self, engine: &Rc<BrowserEngine>) {
        self.poll_runtime(engine);
        match self.active_tab {
            DevToolsTab::Elements => {
                self.request_dom_tree(engine);
                if let Some(path) = self.selected_path.clone() {
                    self.request_inspect_element(engine, &path, false);
                }
            }
            DevToolsTab::Console | DevToolsTab::Network => {}
            DevToolsTab::Application => {
                self.request_storage_snapshot(engine);
            }
            DevToolsTab::Performance => {
                self.request_performance_snapshot(engine);
            }
        }
    }

    fn poll_runtime(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tx = self.tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_poll_runtime_script(), move |res| {
            if let Ok(val) = res
                && let Some(s) = extract_json_string(&val)
                && let Some(payload) = parse_runtime_poll_json(s)
            {
                let _ = tx.send(DevToolsEvent::RuntimePolled(payload));
            }
        });
    }

    fn request_dom_tree(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tx = self.tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_dom_tree_script(14, 600), move |res| {
            if let Ok(val) = res
                && let Some(s) = extract_json_string(&val)
            {
                let _ = tx.send(DevToolsEvent::DomTree(parse_dom_tree_json(s)));
            }
        });
    }

    fn request_inspect_element(&self, engine: &Rc<BrowserEngine>, path: &str, highlight: bool) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tx = self.tx.clone();
        engine.eval_js_with_ui_notify(
            &wv,
            build_inspect_element_script(path, highlight),
            move |res| {
                if let Ok(val) = res
                    && let Some(s) = extract_json_string(&val)
                {
                    let _ = tx.send(DevToolsEvent::ElementInspected(
                        parse_element_inspection_json(s),
                    ));
                }
            },
        );
    }

    fn request_storage_snapshot(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tx = self.tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_storage_snapshot_script(), move |res| {
            if let Ok(val) = res
                && let Some(s) = extract_json_string(&val)
                && let Some(snap) = parse_storage_snapshot_json(s)
            {
                let _ = tx.send(DevToolsEvent::StorageLoaded(snap));
            }
        });
    }

    fn request_performance_snapshot(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tx = self.tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_performance_snapshot_script(), move |res| {
            if let Ok(val) = res
                && let Some(s) = extract_json_string(&val)
                && let Some(snap) = parse_performance_snapshot_json(s)
            {
                let _ = tx.send(DevToolsEvent::PerformanceLoaded(snap));
            }
        });
    }

    fn request_micro_benchmark(&self, engine: &Rc<BrowserEngine>) {
        let Some(wv) = engine.active_webview() else {
            return;
        };
        let tx = self.tx.clone();
        engine.eval_js_with_ui_notify(&wv, build_micro_benchmark_script(), move |res| {
            if let Ok(val) = res
                && let Some(s) = extract_json_string(&val)
                && let Some(bench) = parse_micro_benchmark_json(s)
            {
                let _ = tx.send(DevToolsEvent::BenchmarkFinished(bench));
            }
        });
    }

    fn render_inner(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
        request_view_source: &mut bool,
    ) {
        let err_count = self
            .page_logs
            .iter()
            .chain(self.repl_logs.iter())
            .filter(|e| e.level == "error")
            .count();
        let warn_count = self
            .page_logs
            .iter()
            .filter(|e| e.level == "warn")
            .count();

        // Top DevTools tab strip
        ui.horizontal(|ui| {
            // Interactive Element Picker button
            let picker_color = if self.picker_active {
                colors.accent
            } else {
                colors.text_primary
            };
            let picker_btn = icons::icon_selectable_button(
                ui,
                self.picker_active,
                Icon::Search,
                14.0,
                Vec2::new(24.0, 22.0),
                picker_color,
                colors.tab_active_bg,
                colors.tab_hover_bg,
            )
            .on_hover_text("Select an element in the page to inspect");
            if picker_btn.clicked()
                && let Some(wv) = engine.active_webview()
            {
                self.picker_active = !self.picker_active;
                engine.eval_js_with_ui_notify(
                    &wv,
                    build_toggle_picker_script(self.picker_active),
                    |_| {},
                );
            }

            ui.separator();

            for (tab, label) in [
                (DevToolsTab::Elements, "Elements"),
                (DevToolsTab::Console, "Console"),
                (DevToolsTab::Network, "Network"),
                (DevToolsTab::Application, "Application"),
                (DevToolsTab::Performance, "Performance"),
            ] {
                let selected = self.active_tab == tab;
                let text = if tab == DevToolsTab::Console && (err_count > 0 || warn_count > 0) {
                    format!("{label} ({err_count}E/{warn_count}W)")
                } else {
                    label.to_string()
                };
                if ui.selectable_label(selected, text).clicked() {
                    self.active_tab = tab;
                    self.refresh_active_tab(engine);
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::Close,
                    12.0,
                    Vec2::new(24.0, 22.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    true,
                    "Close DevTools (F12)",
                )
                .clicked()
                {
                    self.open = false;
                    self.picker_active = false;
                    if let Some(wv) = engine.active_webview() {
                        engine.eval_js_with_ui_notify(&wv, build_clear_highlight_script(), |_| {});
                    }
                }

                let (dock_icon, dock_label, dock_tip) = match self.dock {
                    DevToolsDock::Bottom => (Icon::DockRight, "Right", "Dock DevTools to right"),
                    DevToolsDock::Right => (Icon::DockBottom, "Bottom", "Dock DevTools to bottom"),
                };
                if icons::icon_text_button(
                    ui,
                    dock_icon,
                    13.0,
                    dock_label,
                    colors.text_primary,
                    colors.text_primary,
                    Color32::TRANSPARENT,
                    colors.tab_hover_bg,
                    6,
                )
                .on_hover_text(dock_tip)
                .clicked()
                {
                    self.dock = match self.dock {
                        DevToolsDock::Bottom => DevToolsDock::Right,
                        DevToolsDock::Right => DevToolsDock::Bottom,
                    };
                }

                if icons::icon_button_with_tooltip(
                    ui,
                    Icon::Reload,
                    13.0,
                    Vec2::new(24.0, 22.0),
                    colors.text_primary,
                    colors.tab_hover_bg,
                    true,
                    "Refresh DevTools data",
                )
                .clicked()
                {
                    self.refresh_active_tab(engine);
                }
            });
        });

        if let Some(ref banner) = self.status_banner {
            ui.label(RichText::new(banner).small().color(colors.text_secondary));
        }

        ui.separator();

        match self.active_tab {
            DevToolsTab::Elements => {
                self.render_elements_tab(ui, engine, colors, request_view_source);
            }
            DevToolsTab::Console => {
                self.render_console_tab(ui, engine, colors);
            }
            DevToolsTab::Network => {
                self.render_network_tab(ui, engine, active_meta, colors);
            }
            DevToolsTab::Application => {
                self.render_application_tab(ui, engine, active_meta, colors);
            }
            DevToolsTab::Performance => {
                self.render_performance_tab(ui, engine, colors);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Tab 1: Elements (DOM & Styles Inspector)
    // -----------------------------------------------------------------------

    fn render_elements_tab(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
        request_view_source: &mut bool,
    ) {
        ui.horizontal(|ui| {
            if ui.button("Refresh DOM").clicked() {
                self.request_dom_tree(engine);
            }
            if ui.button("Clear Highlight").clicked()
                && let Some(wv) = engine.active_webview()
            {
                self.picker_active = false;
                engine.eval_js_with_ui_notify(&wv, build_clear_highlight_script(), |_| {});
            }
            if ui.button("View Source").clicked() {
                *request_view_source = true;
            }
            ui.label("Filter:");
            ui.add(
                TextEdit::singleline(&mut self.dom_filter)
                    .desired_width(180.0)
                    .hint_text("tag, #id, .class…"),
            );
        });
        ui.add_space(4.0);

        let avail = ui.available_size();
        let side_by_side = self.dock == DevToolsDock::Bottom && avail.x >= 680.0;

        let mut clicked_path: Option<String> = None;
        let mut revealed = false;
        let reveal_target = self.pending_reveal_path.clone();

        if side_by_side {
            let left_w = (avail.x * 0.52).max(260.0);
            let right_w = (avail.x - left_w - 10.0).max(220.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, avail.y),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ScrollArea::both()
                            .id_salt("devtools_dom_tree_scroll")
                            .show(ui, |ui| {
                                if let Some(ref tree) = self.dom_tree.clone() {
                                    let filter = self.dom_filter.trim().to_ascii_lowercase();
                                    render_dom_node(
                                        ui,
                                        tree,
                                        0,
                                        &filter,
                                        self.selected_path.as_deref(),
                                        reveal_target.as_deref(),
                                        colors,
                                        &mut clicked_path,
                                        &mut revealed,
                                    );
                                } else {
                                    ui.label(
                                        RichText::new("No DOM snapshot yet — click Refresh DOM.")
                                            .color(colors.text_muted),
                                    );
                                }
                            });
                    },
                );

                ui.separator();

                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, avail.y),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        self.render_element_inspector_pane(ui, engine, colors);
                    },
                );
            });
        } else {
            let half_h = (avail.y * 0.46).max(120.0);
            ScrollArea::both()
                .id_salt("devtools_dom_tree_stacked")
                .max_height(half_h)
                .show(ui, |ui| {
                    if let Some(ref tree) = self.dom_tree.clone() {
                        let filter = self.dom_filter.trim().to_ascii_lowercase();
                        render_dom_node(
                            ui,
                            tree,
                            0,
                            &filter,
                            self.selected_path.as_deref(),
                            reveal_target.as_deref(),
                            colors,
                            &mut clicked_path,
                            &mut revealed,
                        );
                    } else {
                        ui.label(
                            RichText::new("No DOM snapshot yet — click Refresh DOM.")
                                .color(colors.text_muted),
                        );
                    }
                });
            ui.separator();
            self.render_element_inspector_pane(ui, engine, colors);
        }

        if revealed {
            self.pending_reveal_path = None;
        }
        if let Some(path) = clicked_path {
            self.selected_path = Some(path.clone());
            self.pending_reveal_path = None;
            self.request_inspect_element(engine, &path, true);
        }
    }

    fn render_element_inspector_pane(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
    ) {
        ScrollArea::vertical()
            .id_salt("devtools_inspector_pane")
            .show(ui, |ui| {
                let Some(info) = self.inspected.clone() else {
                    ui.label(
                        RichText::new("Select an element in the DOM tree to inspect styles & box model.")
                            .color(colors.text_muted),
                    );
                    return;
                };

                // Header breadcrumb
                let mut heading = format!("<{}>", info.tag);
                if !info.id.is_empty() {
                    heading.push_str(&format!("#{}", info.id));
                }
                for cls in info.classes.iter().take(4) {
                    heading.push_str(&format!(".{cls}"));
                }
                ui.label(RichText::new(heading).monospace().strong().color(colors.accent));

                // 1. Visual Box Model Diagram
                ui.add_space(4.0);
                ui.collapsing("Box Model", |ui| {
                    paint_box_model_diagram(ui, &info.box_model, colors);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "display: {}  |  position: {}  |  box-sizing: {}",
                                info.box_model.display,
                                info.box_model.position,
                                info.box_model.box_sizing
                            ))
                            .monospace()
                            .small()
                            .color(colors.text_secondary),
                        );
                    });
                });

                // 2. Live Inline Style Editor
                ui.collapsing("Inline Style Editor", |ui| {
                    if !info.inline_style.is_empty() {
                        ui.label(
                            RichText::new(format!("style=\"{}\"", info.inline_style))
                                .monospace()
                                .small()
                                .color(colors.text_secondary),
                        );
                    }
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut self.inline_prop_input)
                                .desired_width(110.0)
                                .hint_text("property (e.g. color)"),
                        );
                        ui.label(":");
                        ui.add(
                            TextEdit::singleline(&mut self.inline_val_input)
                                .desired_width(110.0)
                                .hint_text("value (empty removes)"),
                        );
                        if ui.button("Apply").clicked()
                            && !self.inline_prop_input.trim().is_empty()
                            && let Some(wv) = engine.active_webview()
                        {
                            let path = info.path.clone();
                            let script = build_apply_inline_style_script(
                                &path,
                                &self.inline_prop_input,
                                &self.inline_val_input,
                            );
                            let tx = self.tx.clone();
                            let prop_label = self.inline_prop_input.trim().to_string();
                            engine.eval_js_with_ui_notify(&wv, script, move |_| {
                                let _ = tx.send(DevToolsEvent::StatusMessage(format!(
                                    "Applied inline style '{prop_label}'."
                                )));
                            });
                            self.request_inspect_element(engine, &path, true);
                        }
                    });
                });

                // 3. Computed Styles
                ui.collapsing("Computed Styles", |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut self.style_filter)
                                .desired_width(140.0)
                                .hint_text("Filter CSS properties…"),
                        );
                        ui.checkbox(&mut self.show_all_computed_styles, "Show all");
                    });
                    let filt = self.style_filter.trim().to_ascii_lowercase();
                    Grid::new("devtools_computed_styles_grid")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            for (prop, val) in &info.computed_styles {
                                if !filt.is_empty() {
                                    if !prop.to_ascii_lowercase().contains(&filt)
                                        && !val.to_ascii_lowercase().contains(&filt)
                                    {
                                        continue;
                                    }
                                } else if !self.show_all_computed_styles
                                    && !KEY_STYLE_PROPS.contains(&prop.as_str())
                                {
                                    continue;
                                }
                                ui.label(
                                    RichText::new(prop)
                                        .monospace()
                                        .small()
                                        .color(colors.accent),
                                );
                                ui.label(
                                    RichText::new(val)
                                        .monospace()
                                        .small()
                                        .color(colors.text_primary),
                                );
                                ui.end_row();
                            }
                        });
                });

                // 4. Attributes & OuterHTML
                ui.collapsing("Attributes & OuterHTML", |ui| {
                    if info.attrs.is_empty() {
                        ui.label(RichText::new("(no attributes)").small().color(colors.text_muted));
                    } else {
                        Grid::new("devtools_attrs_grid")
                            .num_columns(2)
                            .striped(true)
                            .show(ui, |ui| {
                                for (k, v) in &info.attrs {
                                    ui.label(
                                        RichText::new(k)
                                            .monospace()
                                            .small()
                                            .color(colors.warning),
                                    );
                                    ui.label(
                                        RichText::new(v)
                                            .monospace()
                                            .small()
                                            .color(colors.success),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                    ui.add_space(4.0);
                    let mut html_preview = info.outer_html.clone();
                    ui.add(
                        TextEdit::multiline(&mut html_preview)
                            .code_editor()
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .interactive(false),
                    );
                });
            });
    }

    // -----------------------------------------------------------------------
    // Tab 2: Console & Interactive JS REPL
    // -----------------------------------------------------------------------

    fn render_console_tab(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
    ) {
        // Filter toolbar
        ui.horizontal(|ui| {
            if ui.button("Clear").clicked() {
                self.page_logs.clear();
                self.repl_logs.clear();
                if let Some(wv) = engine.active_webview() {
                    engine.eval_js_with_ui_notify(
                        &wv,
                        "if (globalThis.__astralisDevTools) globalThis.__astralisDevTools.clearLogs();"
                            .to_string(),
                        |_| {},
                    );
                }
            }
            ui.separator();
            for (filt, label) in [
                (ConsoleLevelFilter::All, "All"),
                (ConsoleLevelFilter::Error, "Errors"),
                (ConsoleLevelFilter::Warn, "Warnings"),
                (ConsoleLevelFilter::Info, "Info/Log"),
                (ConsoleLevelFilter::Debug, "Debug"),
            ] {
                if ui
                    .selectable_label(self.console_level_filter == filt, label)
                    .clicked()
                {
                    self.console_level_filter = filt;
                }
            }
            ui.separator();
            ui.add(
                TextEdit::singleline(&mut self.console_text_filter)
                    .desired_width(160.0)
                    .hint_text("Filter console…"),
            );
        });

        ui.separator();

        // Reserve bottom space for REPL input bar.
        let log_height = (ui.available_height() - 34.0).max(60.0);
        let text_filt = self.console_text_filter.trim().to_ascii_lowercase();

        let mut combined: Vec<&ConsoleEntry> =
            Vec::with_capacity(self.page_logs.len() + self.repl_logs.len());
        combined.extend(self.page_logs.iter());
        combined.extend(self.repl_logs.iter());
        combined.sort_by_key(|e| e.timestamp_ms);

        ScrollArea::vertical()
            .id_salt("devtools_console_scroll")
            .max_height(log_height)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let mut shown = 0usize;
                for entry in combined {
                    let level_ok = match self.console_level_filter {
                        ConsoleLevelFilter::All => true,
                        ConsoleLevelFilter::Error => entry.level == "error",
                        ConsoleLevelFilter::Warn => entry.level == "warn",
                        ConsoleLevelFilter::Info => {
                            matches!(entry.level.as_str(), "log" | "info" | "repl-in" | "repl-out")
                        }
                        ConsoleLevelFilter::Debug => entry.level == "debug",
                    };
                    if !level_ok {
                        continue;
                    }
                    if !text_filt.is_empty()
                        && !entry.text.to_ascii_lowercase().contains(&text_filt)
                        && !entry.source.to_ascii_lowercase().contains(&text_filt)
                    {
                        continue;
                    }
                    shown += 1;

                    let (badge, col) = match entry.level.as_str() {
                        "error" => ("ERR", colors.danger),
                        "warn" => ("WRN", colors.warning),
                        "info" => ("INF", colors.accent),
                        "debug" => ("DBG", colors.text_muted),
                        "repl-in" => ("IN ", colors.accent),
                        "repl-out" => ("OUT", colors.success),
                        _ => ("LOG", colors.text_primary),
                    };

                    let ts_str = format_ms_timestamp(entry.timestamp_ms);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(ts_str).monospace().small().color(colors.text_muted));
                        ui.label(RichText::new(format!("[{badge}]")).monospace().small().strong().color(col));
                        ui.label(RichText::new(&entry.text).monospace().small().color(col));
                        if !entry.source.is_empty() {
                            ui.label(
                                RichText::new(format!("({})", entry.source))
                                    .monospace()
                                    .small()
                                    .color(colors.text_muted),
                            );
                        }
                    });
                }

                if shown == 0 {
                    ui.label(
                        RichText::new("Console is empty. Evaluate JavaScript below or interact with the page.")
                            .small()
                            .color(colors.text_muted),
                    );
                }
            });

        ui.separator();

        // Interactive JS REPL prompt
        ui.horizontal(|ui| {
            ui.label(RichText::new(">").monospace().strong().color(colors.accent));
            let repl_id = Id::unique("devtools_console_repl");
            let resp = ui.add_sized(
                Vec2::new((ui.available_width() - 62.0).max(120.0), 22.0),
                TextEdit::singleline(&mut self.repl_input)
                    .id(repl_id)
                    .font(FontId::monospace(12.5))
                    .hint_text("Evaluate JavaScript in active tab (Enter to run, Up/Down history)…"),
            );
            if self.focus_repl_requested {
                self.focus_repl_requested = false;
                resp.request_focus();
            }

            let mut run_now = false;
            if resp.has_focus() {
                if ui.input(|i| i.key_pressed(Key::ArrowUp)) && !self.repl_history.is_empty() {
                    let next_idx = match self.repl_history_cursor {
                        None => self.repl_history.len() - 1,
                        Some(idx) => idx.saturating_sub(1),
                    };
                    self.repl_history_cursor = Some(next_idx);
                    self.repl_input = self.repl_history[next_idx].clone();
                } else if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                    match self.repl_history_cursor {
                        Some(idx) if idx + 1 < self.repl_history.len() => {
                            let next = idx + 1;
                            self.repl_history_cursor = Some(next);
                            self.repl_input = self.repl_history[next].clone();
                        }
                        _ => {
                            self.repl_history_cursor = None;
                            self.repl_input.clear();
                        }
                    }
                }
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                run_now = true;
                resp.request_focus();
            }
            if ui.button("Run").clicked() {
                run_now = true;
            }

            if run_now {
                let expr = self.repl_input.trim().to_string();
                if !expr.is_empty() {
                    if self.repl_history.last().map(String::as_str) != Some(expr.as_str()) {
                        self.repl_history.push(expr.clone());
                    }
                    self.repl_history_cursor = None;
                    self.repl_input.clear();

                    if let Some(wv) = engine.active_webview() {
                        let tx = self.tx.clone();
                        let script = build_repl_eval_script(&expr);
                        engine.eval_js_with_ui_notify(&wv, script, move |res| {
                            let eval_res = match res {
                                Ok(val) => extract_json_string(&val)
                                    .and_then(parse_repl_eval_json)
                                    .unwrap_or_else(|| ReplEvalResult {
                                        ok: true,
                                        value: format!("{val:?}"),
                                        value_type: "value".to_string(),
                                        error: None,
                                    }),
                                Err(err) => ReplEvalResult {
                                    ok: false,
                                    value: String::new(),
                                    value_type: "error".to_string(),
                                    error: Some(format!("{err:?}")),
                                },
                            };
                            let _ = tx.send(DevToolsEvent::ReplResult {
                                expr,
                                result: eval_res,
                            });
                        });
                    }
                }
            }
        });
    }

    // -----------------------------------------------------------------------
    // Tab 3: Network Inspector
    // -----------------------------------------------------------------------

    fn render_network_tab(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
    ) {
        let engine_records = active_meta
            .map(|m| engine.network_log_for_tab(m.id))
            .unwrap_or_default();
        let all_entries =
            merge_network_entries(&engine_records, &self.page_network, &self.resource_timing);

        let total_bytes: u64 = all_entries.iter().map(|e| e.transfer_size).sum();

        ui.horizontal_wrapped(|ui| {
            if ui.button("Clear").clicked() {
                self.page_network.clear();
                self.resource_timing.clear();
                self.selected_network_id = None;
                if let Some(m) = active_meta {
                    engine.clear_network_log(m.id);
                }
                if let Some(wv) = engine.active_webview() {
                    engine.eval_js_with_ui_notify(
                        &wv,
                        "if (globalThis.__astralisDevTools) globalThis.__astralisDevTools.clearNetwork(); if (performance && performance.clearResourceTimings) performance.clearResourceTimings();"
                            .to_string(),
                        |_| {},
                    );
                }
            }
            ui.separator();
            for (filt, label) in [
                (NetworkTypeFilter::All, "All"),
                (NetworkTypeFilter::Document, "Doc"),
                (NetworkTypeFilter::FetchXhr, "Fetch/XHR"),
                (NetworkTypeFilter::Script, "JS"),
                (NetworkTypeFilter::Stylesheet, "CSS"),
                (NetworkTypeFilter::Image, "Img"),
                (NetworkTypeFilter::Blocked, "Blocked"),
                (NetworkTypeFilter::Other, "Other"),
            ] {
                if ui
                    .selectable_label(self.network_type_filter == filt, label)
                    .clicked()
                {
                    self.network_type_filter = filt;
                }
            }
            ui.add(
                TextEdit::singleline(&mut self.network_text_filter)
                    .desired_width(140.0)
                    .hint_text("Filter URL…"),
            );
            ui.label(
                RichText::new(format!(
                    "{} reqs · {}",
                    all_entries.len(),
                    format_bytes(total_bytes)
                ))
                .small()
                .color(colors.text_muted),
            );
        });

        ui.separator();

        let text_filt = self.network_text_filter.trim().to_ascii_lowercase();
        let filtered: Vec<NetworkEntry> = all_entries
            .into_iter()
            .filter(|e| matches_network_filter(e, self.network_type_filter, &text_filt))
            .collect();

        let max_end_ms = filtered
            .iter()
            .map(|e| e.start_time_ms + e.duration_ms.max(1.0))
            .fold(1.0_f64, f64::max);

        let detail_open = self.selected_network_id.is_some();
        let table_max_h = if detail_open {
            (ui.available_height() * 0.58).max(80.0)
        } else {
            ui.available_height().max(80.0)
        };

        ScrollArea::vertical()
            .id_salt("devtools_network_table_scroll")
            .max_height(table_max_h)
            .show(ui, |ui| {
                Grid::new("devtools_network_grid")
                    .num_columns(7)
                    .striped(true)
                    .min_col_width(48.0)
                    .show(ui, |ui| {
                        for hdr in ["Status", "Method", "Name", "Type", "Size", "Time", "Waterfall"] {
                            ui.label(RichText::new(hdr).strong().small().color(colors.text_secondary));
                        }
                        ui.end_row();

                        for entry in &filtered {
                            let selected = self.selected_network_id.as_deref() == Some(entry.id.as_str());
                            let status_color = if entry.blocked || entry.status >= 400 || entry.status == 0 {
                                colors.danger
                            } else if entry.status >= 300 {
                                colors.accent
                            } else {
                                colors.success
                            };
                            let status_label = if entry.blocked {
                                "BLOCK".to_string()
                            } else if entry.status > 0 {
                                entry.status.to_string()
                            } else {
                                "ERR".to_string()
                            };

                            ui.label(
                                RichText::new(status_label)
                                    .monospace()
                                    .small()
                                    .strong()
                                    .color(status_color),
                            );
                            ui.label(RichText::new(&entry.method).monospace().small());

                            let name_resp = ui
                                .selectable_label(
                                    selected,
                                    RichText::new(short_url_name(&entry.url)).monospace().small(),
                                )
                                .on_hover_text(&entry.url);
                            if name_resp.clicked() {
                                self.selected_network_id = Some(entry.id.clone());
                            }

                            ui.label(
                                RichText::new(&entry.resource_type)
                                    .small()
                                    .color(colors.text_secondary),
                            );
                            ui.label(
                                RichText::new(format_bytes(entry.transfer_size))
                                    .monospace()
                                    .small(),
                            );
                            ui.label(
                                RichText::new(format!("{:.1} ms", entry.duration_ms))
                                    .monospace()
                                    .small(),
                            );

                            // Mini Waterfall bar
                            let (bar_rect, _) =
                                ui.allocate_exact_size(Vec2::new(110.0, 12.0), Sense::hover());
                            ui.painter().rect_filled(
                                bar_rect,
                                CornerRadius::same(2),
                                colors.input_bg,
                            );
                            let frac_start = (entry.start_time_ms / max_end_ms).clamp(0.0, 0.96) as f32;
                            let frac_len =
                                (entry.duration_ms.max(1.0) / max_end_ms).clamp(0.04, 1.0 - frac_start as f64) as f32;
                            let fill_rect = Rect::from_min_max(
                                Pos2::new(bar_rect.min.x + bar_rect.width() * frac_start, bar_rect.min.y + 2.0),
                                Pos2::new(
                                    bar_rect.min.x + bar_rect.width() * (frac_start + frac_len),
                                    bar_rect.max.y - 2.0,
                                ),
                            );
                            ui.painter()
                                .rect_filled(fill_rect, CornerRadius::same(2), status_color);

                            ui.end_row();
                        }
                    });
            });

        // Selected request detail pane
        if let Some(ref sel_id) = self.selected_network_id.clone()
            && let Some(entry) = filtered.iter().find(|e| &e.id == sel_id)
        {
            ui.separator();
            ui.horizontal(|ui| {
                ui.strong("Request Details");
                if ui.small_button("Close").clicked() {
                    self.selected_network_id = None;
                }
            });
            ScrollArea::vertical()
                .id_salt("devtools_network_detail_scroll")
                .show(ui, |ui| {
                    ui.label(RichText::new(format!("URL: {}", entry.url)).monospace().small());
                    ui.label(
                        RichText::new(format!(
                            "Method: {}  ·  Status: {} {}  ·  Type: {}  ·  Source: {}  ·  Size: {}",
                            entry.method,
                            entry.status,
                            entry.status_text,
                            entry.resource_type,
                            entry.source,
                            format_bytes(entry.transfer_size)
                        ))
                        .small()
                        .color(colors.text_secondary),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Timing — Start: {:.1} ms · DNS: {:.1} ms · Connect: {:.1} ms · TTFB: {:.1} ms · Download: {:.1} ms · Total: {:.1} ms",
                            entry.start_time_ms,
                            entry.dns_ms,
                            entry.connect_ms,
                            entry.ttfb_ms,
                            entry.download_ms,
                            entry.duration_ms
                        ))
                        .monospace()
                        .small(),
                    );
                });
        }
    }

    // -----------------------------------------------------------------------
    // Tab 4: Application / Storage Inspector
    // -----------------------------------------------------------------------

    fn render_application_tab(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        active_meta: Option<&TabMetadata>,
        colors: ChromeColors,
    ) {
        ui.horizontal(|ui| {
            for (sub, label) in [
                (StorageSubTab::LocalStorage, "localStorage"),
                (StorageSubTab::SessionStorage, "sessionStorage"),
                (StorageSubTab::Cookies, "Encrypted Cookies"),
                (StorageSubTab::Document, "Document & APIs"),
            ] {
                if ui
                    .selectable_label(self.storage_sub_tab == sub, label)
                    .clicked()
                {
                    self.storage_sub_tab = sub;
                    self.request_storage_snapshot(engine);
                }
            }
            if ui.button("Reload").clicked() {
                self.request_storage_snapshot(engine);
            }
        });
        ui.separator();

        ScrollArea::vertical()
            .id_salt("devtools_app_storage_scroll")
            .show(ui, |ui| match self.storage_sub_tab {
                StorageSubTab::LocalStorage | StorageSubTab::SessionStorage => {
                    let is_session = self.storage_sub_tab == StorageSubTab::SessionStorage;
                    let (items, err_opt) = if is_session {
                        (
                            self.storage_snapshot.session_storage.clone(),
                            self.storage_snapshot.session_storage_error.clone(),
                        )
                    } else {
                        (
                            self.storage_snapshot.local_storage.clone(),
                            self.storage_snapshot.local_storage_error.clone(),
                        )
                    };

                    if let Some(err) = err_opt {
                        ui.label(
                            RichText::new(format!("Storage unavailable for this origin: {err}"))
                                .small()
                                .color(colors.warning),
                        );
                    }

                    // Add / Update row
                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut self.new_storage_key)
                                .desired_width(140.0)
                                .hint_text("Key"),
                        );
                        ui.add(
                            TextEdit::singleline(&mut self.new_storage_val)
                                .desired_width(200.0)
                                .hint_text("Value"),
                        );
                        if ui.button("Set").clicked()
                            && !self.new_storage_key.is_empty()
                            && let Some(wv) = engine.active_webview()
                        {
                            let script = build_storage_set_script(
                                is_session,
                                &self.new_storage_key,
                                &self.new_storage_val,
                            );
                            engine.eval_js_with_ui_notify(&wv, script, |_| {});
                            self.new_storage_key.clear();
                            self.new_storage_val.clear();
                            self.request_storage_snapshot(engine);
                        }
                        if ui.button("Clear All").clicked()
                            && let Some(wv) = engine.active_webview()
                        {
                            engine.eval_js_with_ui_notify(
                                &wv,
                                build_storage_clear_script(is_session),
                                |_| {},
                            );
                            self.request_storage_snapshot(engine);
                        }
                    });
                    ui.add_space(4.0);

                    if items.is_empty() {
                        ui.label(
                            RichText::new("No storage entries.")
                                .small()
                                .color(colors.text_muted),
                        );
                    } else {
                        let mut remove_key: Option<String> = None;
                        Grid::new("devtools_kv_storage_grid")
                            .num_columns(3)
                            .striped(true)
                            .show(ui, |ui| {
                                ui.strong("Key");
                                ui.strong("Value");
                                ui.strong("Action");
                                ui.end_row();
                                for (k, v) in &items {
                                    ui.label(RichText::new(k).monospace().small().color(colors.accent));
                                    ui.label(RichText::new(v).monospace().small());
                                    if ui.small_button("Delete").clicked() {
                                        remove_key = Some(k.clone());
                                    }
                                    ui.end_row();
                                }
                            });
                        if let Some(k) = remove_key
                            && let Some(wv) = engine.active_webview()
                        {
                            engine.eval_js_with_ui_notify(
                                &wv,
                                build_storage_remove_script(is_session, &k),
                                |_| {},
                            );
                            self.request_storage_snapshot(engine);
                        }
                    }
                }
                StorageSubTab::Cookies => {
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.show_all_profile_cookies, "Show all profile cookies");
                        if ui.button("Sync from Servo").clicked() {
                            engine.sync_cookies_to_encrypted_store();
                        }
                    });
                    let cookies = if self.show_all_profile_cookies {
                        engine.profile.cookies.all_cookies()
                    } else if let Some(url) = active_meta.and_then(|m| m.url.as_ref()) {
                        engine.profile.cookies.cookies_for_url(url, true)
                    } else {
                        Vec::new()
                    };
                    if cookies.is_empty() {
                        ui.label(
                            RichText::new("No encrypted profile cookies for this origin.")
                                .small()
                                .color(colors.text_muted),
                        );
                    } else {
                        Grid::new("devtools_cookies_grid")
                            .num_columns(6)
                            .striped(true)
                            .show(ui, |ui| {
                                for h in ["Name", "Value", "Domain", "Path", "Flags", "SameSite"] {
                                    ui.strong(h);
                                }
                                ui.end_row();
                                for c in cookies {
                                    ui.label(RichText::new(&c.name).monospace().small().color(colors.accent));
                                    let val_preview: String = c.value.chars().take(36).collect();
                                    ui.label(RichText::new(val_preview).monospace().small());
                                    ui.label(RichText::new(&c.domain).monospace().small());
                                    ui.label(RichText::new(&c.path).monospace().small());
                                    let mut flags = Vec::new();
                                    if c.secure {
                                        flags.push("Secure");
                                    }
                                    if c.http_only {
                                        flags.push("HttpOnly");
                                    }
                                    if c.is_session() {
                                        flags.push("Session");
                                    }
                                    ui.label(RichText::new(flags.join(", ")).small());
                                    ui.label(RichText::new(format!("{:?}", c.same_site)).small());
                                    ui.end_row();
                                }
                            });
                    }
                }
                StorageSubTab::Document => {
                    let d = &self.storage_snapshot.document;
                    Grid::new("devtools_doc_meta_grid")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            for (k, v) in [
                                ("document.title", d.title.as_str()),
                                ("URL", d.url.as_str()),
                                ("Origin", d.origin.as_str()),
                                ("compatMode", d.compat_mode.as_str()),
                                ("characterSet", d.character_set.as_str()),
                                ("readyState", d.ready_state.as_str()),
                                ("referrer", d.referrer.as_str()),
                                ("Cookies Enabled", if d.cookie_enabled { "Yes" } else { "No" }),
                                ("WebAssembly", if d.wasm_available { "Available" } else { "Unavailable" }),
                                ("WebGL 1", if d.webgl_available { "Available" } else { "Unavailable" }),
                                ("WebGL 2", if d.webgl2_available { "Available" } else { "Unavailable" }),
                                (
                                    "ServiceWorker",
                                    if d.service_worker_available { "Available" } else { "Unavailable" },
                                ),
                            ] {
                                ui.label(RichText::new(k).strong().small().color(colors.text_secondary));
                                ui.label(RichText::new(v).monospace().small());
                                ui.end_row();
                            }
                        });
                }
            });
    }

    // -----------------------------------------------------------------------
    // Tab 5: Performance & Memory
    // -----------------------------------------------------------------------

    fn render_performance_tab(
        &mut self,
        ui: &mut Ui,
        engine: &Rc<BrowserEngine>,
        colors: ChromeColors,
    ) {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Refresh Metrics").clicked() {
                self.request_performance_snapshot(engine);
            }
            if ui.button("Collect Servo Memory Report").clicked() {
                engine.request_memory_report();
            }
            if ui.button("Run Quick DOM/Style Micro-Benchmark").clicked() {
                self.request_micro_benchmark(engine);
            }
        });
        ui.separator();

        ScrollArea::vertical()
            .id_salt("devtools_perf_scroll")
            .show(ui, |ui| {
                let p = &self.perf_snapshot;

                // 1. Navigation Timing Breakdown
                ui.label(RichText::new("Navigation Timing").strong());
                let metrics = [
                    ("DNS Lookup", p.dns_ms, colors.accent),
                    ("TCP Connect", p.tcp_ms, colors.accent),
                    ("TLS Handshake", p.tls_ms, colors.warning),
                    ("TTFB (Response Start)", p.ttfb_ms, colors.success),
                    ("DOM Interactive", p.dom_interactive_ms, colors.success),
                    ("DOM Content Loaded", p.dom_content_loaded_ms, colors.accent),
                    ("DOM Complete", p.dom_complete_ms, colors.accent),
                    ("Load Event", p.load_event_ms, colors.success),
                ];
                let max_ms = metrics
                    .iter()
                    .map(|(_, v, _)| *v)
                    .fold(1.0_f64, f64::max);

                Grid::new("devtools_perf_timing_grid")
                    .num_columns(3)
                    .striped(true)
                    .show(ui, |ui| {
                        for (label, ms, bar_col) in metrics {
                            ui.label(RichText::new(label).small());
                            ui.label(RichText::new(format!("{ms:.2} ms")).monospace().small());
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::new(180.0, 12.0), Sense::hover());
                            ui.painter()
                                .rect_filled(rect, CornerRadius::same(3), colors.input_bg);
                            let frac = (ms / max_ms).clamp(0.0, 1.0) as f32;
                            if frac > 0.0 {
                                let fill = Rect::from_min_max(
                                    rect.min,
                                    Pos2::new(rect.min.x + (rect.width() * frac).max(3.0), rect.max.y),
                                );
                                ui.painter().rect_filled(fill, CornerRadius::same(3), bar_col);
                            }
                            ui.end_row();
                        }
                    });

                ui.add_space(8.0);

                // 2. DOM, Heap & Frame Stats
                ui.label(RichText::new("DOM & Runtime Stats").strong());
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Elements: {}  ·  Total Nodes: {}  ·  Max Depth: {}  ·  Scripts: {}  ·  Stylesheets: {}  ·  Images: {}",
                            p.element_count,
                            p.node_count,
                            p.max_dom_depth,
                            p.script_count,
                            p.stylesheet_count,
                            p.image_count
                        ))
                        .monospace()
                        .small(),
                    );
                });
                let heap_str = match (p.js_heap_used_bytes, p.js_heap_total_bytes) {
                    (Some(used), Some(total)) => format!(
                        "JS Heap: {} / {}",
                        format_bytes(used),
                        format_bytes(total)
                    ),
                    _ => "JS Heap: (not exposed by engine)".to_string(),
                };
                let frame_str = match p.frame_ms {
                    Some(ms) if ms > 0.0 => format!("Frame Time: {ms:.2} ms (~{:.0} FPS)", 1000.0 / ms),
                    _ => "Frame Time: measuring…".to_string(),
                };
                ui.label(
                    RichText::new(format!("{heap_str}  ·  {frame_str}"))
                        .monospace()
                        .small()
                        .color(colors.text_secondary),
                );

                // 3. Micro-benchmark output
                if let Some(ref bench) = self.benchmark_result {
                    ui.add_space(8.0);
                    ui.group(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "DOM/Style Micro-Benchmark ({} nodes)",
                                bench.nodes_tested
                            ))
                            .strong(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "DOM Create: {:.2} ms  ·  Style Recalc: {:.2} ms  ·  querySelectorAll (×25): {:.2} ms  ·  JS Compute (50k ops): {:.2} ms  ·  Total: {:.2} ms",
                                bench.dom_create_ms,
                                bench.style_recalc_ms,
                                bench.query_selector_ms,
                                bench.js_compute_ms,
                                bench.total_ms
                            ))
                            .monospace()
                            .small()
                            .color(colors.success),
                        );
                    });
                }

                // 4. Servo Memory Report
                if let Some(report) = engine.latest_memory_report() {
                    ui.add_space(8.0);
                    ui.group(|ui| {
                        ui.label(RichText::new("Servo Engine Memory Report").strong());
                        ui.label(RichText::new(report).monospace().small());
                    });
                }
            });
    }
}

// ---------------------------------------------------------------------------
// UI Rendering Helpers (DOM Tree & Visual Box Model)
// ---------------------------------------------------------------------------

fn dom_node_matches_filter(node: &DomNodeSnapshot, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    if node.tag.to_ascii_lowercase().contains(filter)
        || node.id.to_ascii_lowercase().contains(filter)
        || node
            .classes
            .iter()
            .any(|c| c.to_ascii_lowercase().contains(filter))
        || node.text_preview.to_ascii_lowercase().contains(filter)
    {
        return true;
    }
    node.children
        .iter()
        .any(|child| dom_node_matches_filter(child, filter))
}

fn format_dom_node_label(node: &DomNodeSnapshot) -> String {
    let mut s = format!("<{}", node.tag);
    if !node.id.is_empty() {
        s.push_str(&format!(" id=\"{}\"", node.id));
    }
    if !node.classes.is_empty() {
        s.push_str(&format!(" class=\"{}\"", node.classes.join(" ")));
    }
    for (k, v) in node.attrs.iter().take(2) {
        let short_v: String = v.chars().take(28).collect();
        s.push_str(&format!(" {k}=\"{short_v}\""));
    }
    s.push('>');
    if !node.text_preview.is_empty() {
        let preview: String = node.text_preview.chars().take(40).collect();
        s.push_str(&format!(" \"{preview}\""));
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn render_dom_node(
    ui: &mut Ui,
    node: &DomNodeSnapshot,
    depth: usize,
    filter: &str,
    selected_path: Option<&str>,
    pending_reveal_path: Option<&str>,
    colors: ChromeColors,
    clicked_path: &mut Option<String>,
    revealed: &mut bool,
) {
    if !dom_node_matches_filter(node, filter) {
        return;
    }

    let is_selected = selected_path == Some(node.path.as_str());
    let should_reveal_self = pending_reveal_path == Some(node.path.as_str());
    let is_reveal_ancestor = pending_reveal_path.is_some_and(|target| {
        target.len() > node.path.len()
            && target.starts_with(node.path.as_str())
            && target.as_bytes().get(node.path.len()) == Some(&b'.')
    });
    let label = format_dom_node_label(node);

    if node.children.is_empty() {
        ui.horizontal(|ui| {
            ui.add_space(14.0);
            let resp = ui.add(
                Button::selectable(
                    is_selected,
                    RichText::new(label)
                        .monospace()
                        .small()
                        .color(if is_selected {
                            colors.text_primary
                        } else {
                            colors.accent
                        }),
                )
                .frame(is_selected),
            );
            if should_reveal_self {
                resp.scroll_to_me(Some(Align::Center));
                *revealed = true;
            }
            if resp.clicked() {
                *clicked_path = Some(node.path.clone());
            }
        });
    } else {
        let id = ui.make_persistent_id(format!("dom_node_{}", node.path));
        let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(
            ui.ctx(),
            id,
            depth < 2 || !filter.is_empty(),
        );
        if is_reveal_ancestor {
            state.set_open(true);
        }
        state
            .show_header(ui, |ui| {
                let resp = ui.add(
                    Button::selectable(
                        is_selected,
                        RichText::new(label)
                            .monospace()
                            .small()
                            .color(if is_selected {
                                colors.text_primary
                            } else {
                                colors.accent
                            }),
                    )
                    .frame(is_selected),
                );
                if should_reveal_self {
                    resp.scroll_to_me(Some(Align::Center));
                    *revealed = true;
                }
                if resp.clicked() {
                    *clicked_path = Some(node.path.clone());
                }
            })
            .body(|ui| {
                for child in &node.children {
                    render_dom_node(
                        ui,
                        child,
                        depth + 1,
                        filter,
                        selected_path,
                        pending_reveal_path,
                        colors,
                        clicked_path,
                        revealed,
                    );
                }
            });
    }
}

/// Paints a Chrome DevTools-style nested Box Model diagram (margin -> border -> padding -> content).
fn paint_box_model_diagram(ui: &mut Ui, bm: &BoxModelSnapshot, colors: ChromeColors) {
    let desired = Vec2::new(260.0, 146.0);
    let (outer_rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter();

    let margin_fill = Color32::from_rgba_unmultiplied(249, 186, 118, 60);
    let border_fill = Color32::from_rgba_unmultiplied(253, 224, 71, 65);
    let padding_fill = Color32::from_rgba_unmultiplied(134, 239, 172, 65);
    let content_fill = Color32::from_rgba_unmultiplied(99, 102, 241, 80);

    let border_rect = outer_rect.shrink2(Vec2::new(26.0, 18.0));
    let padding_rect = border_rect.shrink2(Vec2::new(24.0, 16.0));
    let content_rect = padding_rect.shrink2(Vec2::new(24.0, 16.0));

    let stroke_muted = Stroke::new(1.0, colors.border);
    let font_xs = FontId::monospace(9.5);
    let font_num = FontId::monospace(10.0);

    // Margin box
    painter.rect(
        outer_rect,
        CornerRadius::same(3),
        margin_fill,
        stroke_muted,
        StrokeKind::Inside,
    );
    painter.text(
        outer_rect.left_top() + Vec2::new(4.0, 2.0),
        Align2::LEFT_TOP,
        "margin",
        font_xs.clone(),
        colors.text_muted,
    );
    paint_box_edge_values(painter, outer_rect, border_rect, &bm.margin, &font_num, colors.text_primary);

    // Border box
    painter.rect(
        border_rect,
        CornerRadius::same(2),
        border_fill,
        stroke_muted,
        StrokeKind::Inside,
    );
    painter.text(
        border_rect.left_top() + Vec2::new(4.0, 1.0),
        Align2::LEFT_TOP,
        "border",
        font_xs.clone(),
        colors.text_muted,
    );
    paint_box_edge_values(painter, border_rect, padding_rect, &bm.border, &font_num, colors.text_primary);

    // Padding box
    painter.rect(
        padding_rect,
        CornerRadius::same(2),
        padding_fill,
        stroke_muted,
        StrokeKind::Inside,
    );
    painter.text(
        padding_rect.left_top() + Vec2::new(4.0, 1.0),
        Align2::LEFT_TOP,
        "padding",
        font_xs,
        colors.text_muted,
    );
    paint_box_edge_values(painter, padding_rect, content_rect, &bm.padding, &font_num, colors.text_primary);

    // Content box
    painter.rect(
        content_rect,
        CornerRadius::same(2),
        content_fill,
        Stroke::new(1.0, colors.accent),
        StrokeKind::Inside,
    );
    painter.text(
        content_rect.center(),
        Align2::CENTER_CENTER,
        format!("{} × {}", format_px(bm.content_width), format_px(bm.content_height)),
        FontId::monospace(11.0),
        colors.text_primary,
    );
}

fn paint_box_edge_values(
    painter: &egui::Painter,
    outer: Rect,
    inner: Rect,
    edges: &BoxModelEdges,
    font: &FontId,
    color: Color32,
) {
    let top_pos = Pos2::new(outer.center().x, (outer.min.y + inner.min.y) * 0.5);
    let bot_pos = Pos2::new(outer.center().x, (inner.max.y + outer.max.y) * 0.5);
    let left_pos = Pos2::new((outer.min.x + inner.min.x) * 0.5, outer.center().y);
    let right_pos = Pos2::new((inner.max.x + outer.max.x) * 0.5, outer.center().y);

    painter.text(top_pos, Align2::CENTER_CENTER, format_px(edges.top), font.clone(), color);
    painter.text(bot_pos, Align2::CENTER_CENTER, format_px(edges.bottom), font.clone(), color);
    painter.text(left_pos, Align2::CENTER_CENTER, format_px(edges.left), font.clone(), color);
    painter.text(right_pos, Align2::CENTER_CENTER, format_px(edges.right), font.clone(), color);
}

fn format_px(v: f32) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{}", v.round() as i32)
    } else {
        format!("{v:.1}")
    }
}

fn format_ms_timestamp(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1000);
    let ms = ts_ms.rem_euclid(1000);
    time::OffsetDateTime::from_unix_timestamp(secs)
        .map(|dt| format!("{:02}:{:02}:{:02}.{:03}", dt.hour(), dt.minute(), dt.second(), ms))
        .unwrap_or_else(|_| "--:--:--.---".to_string())
}

fn matches_network_filter(entry: &NetworkEntry, filter: NetworkTypeFilter, text: &str) -> bool {
    let type_ok = match filter {
        NetworkTypeFilter::All => true,
        NetworkTypeFilter::Document => entry.resource_type.eq_ignore_ascii_case("document"),
        NetworkTypeFilter::FetchXhr => matches!(
            entry.resource_type.to_ascii_lowercase().as_str(),
            "fetch" | "xhr" | "xmlhttprequest"
        ),
        NetworkTypeFilter::Script => entry.resource_type.eq_ignore_ascii_case("script"),
        NetworkTypeFilter::Stylesheet => matches!(
            entry.resource_type.to_ascii_lowercase().as_str(),
            "link" | "css" | "stylesheet"
        ),
        NetworkTypeFilter::Image => matches!(
            entry.resource_type.to_ascii_lowercase().as_str(),
            "img" | "image" | "svg"
        ),
        NetworkTypeFilter::Blocked => entry.blocked,
        NetworkTypeFilter::Other => !matches!(
            entry.resource_type.to_ascii_lowercase().as_str(),
            "document" | "fetch" | "xhr" | "xmlhttprequest" | "script" | "link" | "css" | "stylesheet" | "img" | "image" | "svg"
        ),
    };
    if !type_ok {
        return false;
    }
    if text.is_empty() {
        return true;
    }
    entry.url.to_ascii_lowercase().contains(text)
        || entry.method.to_ascii_lowercase().contains(text)
        || entry.resource_type.to_ascii_lowercase().contains(text)
        || entry.status_text.to_ascii_lowercase().contains(text)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dom_tree_and_filters_nodes() {
        let json = r#"{
            "path": "0",
            "tag": "html",
            "id": "",
            "classes": [],
            "attrs": [["lang", "en"]],
            "textPreview": "",
            "childCount": 1,
            "children": [{
                "path": "0.0",
                "tag": "body",
                "id": "main",
                "classes": ["dark", "shell"],
                "attrs": [],
                "textPreview": "Hello Astralis",
                "childCount": 0,
                "children": []
            }]
        }"#;
        let tree = parse_dom_tree_json(json).expect("valid DOM snapshot");
        assert_eq!(tree.tag, "html");
        assert_eq!(tree.children.len(), 1);
        assert_eq!(tree.children[0].id, "main");
        assert_eq!(tree.children[0].classes, vec!["dark", "shell"]);
        assert!(dom_node_matches_filter(&tree, "astralis"));
        assert!(dom_node_matches_filter(&tree, "shell"));
        assert!(!dom_node_matches_filter(&tree, "nonexistent"));

        assert!(parse_dom_tree_json("null").is_none());
        assert!(parse_dom_tree_json(r#"{"error":"boom"}"#).is_none());
    }

    #[test]
    fn parses_element_inspection_and_box_model() {
        let json = r#"{
            "path": "0.1.0",
            "tag": "div",
            "id": "hero",
            "classes": ["card"],
            "attrs": [["id", "hero"], ["data-role", "banner"]],
            "inlineStyle": "color: red;",
            "outerHtml": "<div id=\"hero\" class=\"card\">Hi</div>",
            "boxModel": {
                "contentWidth": 320.5,
                "contentHeight": 120.0,
                "padding": { "top": 12, "right": 16, "bottom": 12, "left": 16 },
                "border": { "top": 1, "right": 1, "bottom": 1, "left": 1 },
                "margin": { "top": 8, "right": 0, "bottom": 8, "left": 0 },
                "boxSizing": "border-box",
                "display": "flex",
                "position": "relative"
            },
            "computedStyles": [["display", "flex"], ["color", "rgb(255, 0, 0)"]]
        }"#;
        let info = parse_element_inspection_json(json).expect("valid element inspection");
        assert_eq!(info.tag, "div");
        assert_eq!(info.id, "hero");
        assert_eq!(info.box_model.content_width, 320.5);
        assert_eq!(info.box_model.padding.left, 16.0);
        assert_eq!(info.box_model.border.top, 1.0);
        assert_eq!(info.box_model.margin.bottom, 8.0);
        assert_eq!(info.box_model.display, "flex");
        assert_eq!(info.computed_styles.len(), 2);
    }

    #[test]
    fn parses_runtime_poll_console_and_merges_network() {
        let poll_json = r#"{
            "logs": [
                {"id": 1, "level": "log", "text": "booted", "timestampMs": 1700000000123, "source": ""},
                {"id": 2, "level": "error", "text": "TypeError: x", "timestampMs": 1700000000500, "source": "app.js:12"}
            ],
            "network": [
                {"id": "fetch-1", "method": "POST", "url": "https://api.example.com/v1/items", "status": 201, "statusText": "Created", "resourceType": "fetch", "transferSize": 512, "durationMs": 42.5, "startTimeMs": 100.0, "source": "fetch", "blocked": false}
            ],
            "resources": [
                {"id": "res-0", "method": "GET", "url": "https://example.com/app.css", "status": 200, "statusText": "", "resourceType": "link", "transferSize": 4096, "durationMs": 15.2, "startTimeMs": 20.0, "source": "resource-timing", "blocked": false, "dnsMs": 2.0, "connectMs": 4.0, "ttfbMs": 5.0, "downloadMs": 4.2}
            ],
            "pickedPath": "0.1.2",
            "pickerActive": false
        }"#;
        let polled = parse_runtime_poll_json(poll_json).expect("valid runtime poll");
        assert_eq!(polled.logs.len(), 2);
        assert_eq!(polled.logs[1].level, "error");
        assert_eq!(polled.picked_path.as_deref(), Some("0.1.2"));

        let engine_records = vec![EngineNetworkRecord {
            method: "GET".into(),
            url: "https://tracker.invalid/pixel.js".into(),
            resource_type: "script".into(),
            status: "blocked (tracker)".into(),
            timestamp_ms: 10,
            blocked: true,
        }];
        let merged = merge_network_entries(&engine_records, &polled.network, &polled.resources);
        assert_eq!(merged.len(), 3);
        assert!(merged.iter().any(|e| e.blocked && e.status == 403));
        assert!(merged.iter().any(|e| e.resource_type == "fetch" && e.status == 201));
        assert!(merged.iter().any(|e| e.resource_type == "link" && e.transfer_size == 4096));
    }

    #[test]
    fn parses_storage_performance_and_benchmark_snapshots() {
        let storage_json = r#"{
            "localStorage": [["theme", "nord"]],
            "sessionStorage": [["step", "2"]],
            "localStorageError": null,
            "sessionStorageError": null,
            "document": {
                "title": "Demo",
                "url": "https://example.com/",
                "origin": "https://example.com",
                "compatMode": "CSS1Compat",
                "characterSet": "UTF-8",
                "readyState": "complete",
                "referrer": "",
                "cookieEnabled": true,
                "wasmAvailable": true,
                "webglAvailable": true,
                "webgl2Available": false,
                "serviceWorkerAvailable": true
            }
        }"#;
        let st = parse_storage_snapshot_json(storage_json).unwrap();
        assert_eq!(st.local_storage, vec![("theme".into(), "nord".into())]);
        assert_eq!(st.session_storage, vec![("step".into(), "2".into())]);
        assert!(st.document.wasm_available);
        assert!(st.document.webgl_available);

        let perf_json = r#"{
            "dnsMs": 1.5, "tcpMs": 3.2, "tlsMs": 4.1, "ttfbMs": 18.4,
            "domInteractiveMs": 50.0, "domContentLoadedMs": 62.5,
            "domCompleteMs": 95.0, "loadEventMs": 102.3,
            "elementCount": 84, "nodeCount": 210, "scriptCount": 3,
            "stylesheetCount": 2, "imageCount": 5, "maxDomDepth": 9,
            "jsHeapUsedBytes": 2097152, "jsHeapTotalBytes": 4194304,
            "jsHeapLimitBytes": null, "frameMs": 16.6
        }"#;
        let perf = parse_performance_snapshot_json(perf_json).unwrap();
        assert_eq!(perf.element_count, 84);
        assert_eq!(perf.ttfb_ms, 18.4);
        assert_eq!(perf.frame_ms, Some(16.6));

        let bench_json = r#"{
            "domCreateMs": 1.2, "styleRecalcMs": 2.4, "querySelectorMs": 0.9,
            "jsComputeMs": 0.7, "totalMs": 5.2, "nodesTested": 250
        }"#;
        let bench = parse_micro_benchmark_json(bench_json).unwrap();
        assert_eq!(bench.nodes_tested, 250);
        assert_eq!(bench.total_ms, 5.2);
    }

    #[test]
    fn builds_safe_js_bridges_for_repl_storage_style_and_find_in_page() {
        // REPL script properly JSON-escapes quotes and newlines.
        let repl = build_repl_eval_script("const x = \"a\\nb\"; ({ x })");
        assert!(repl.contains("const code = "));
        assert!(repl.contains("JSON.stringify"));
        let repl_res = parse_repl_eval_json(
            r#"{"ok":true,"value":"{\n  \"x\": \"a\\nb\"\n}","valueType":"object","error":null}"#,
        )
        .unwrap();
        assert!(repl_res.ok);
        assert_eq!(repl_res.value_type, "object");

        // Inline style script escapes inputs cleanly.
        let style_js = build_apply_inline_style_script("0.1.0", "background-color", "rebeccapurple");
        assert!(style_js.contains("\"background-color\""));
        assert!(style_js.contains("\"rebeccapurple\""));

        // Storage scripts target the right storage area.
        let set_ls = build_storage_set_script(false, "k'\"1", "val");
        assert!(set_ls.contains("window.localStorage.setItem"));
        let rm_ss = build_storage_remove_script(true, "k1");
        assert!(rm_ss.contains("window.sessionStorage.removeItem"));

        // Find-in-Page scripts escape queries and parse match counts cleanly.
        let find_js = build_find_in_page_script("hello \"world\"", true);
        assert!(find_js.contains("data-astralis-find"));
        assert!(find_js.contains("const caseSensitive = true;"));
        assert!(build_find_step_script(1).contains("st.idx + (1)"));
        assert!(build_find_step_script(-1).contains("st.idx + (-1)"));
        assert!(build_find_clear_script().contains("data-astralis-find"));

        let parsed_find = parse_find_result(&JSValue::String(
            r#"{"total":12,"current":3}"#.to_string(),
        ))
        .unwrap();
        assert_eq!(parsed_find, FindMatchResult { total: 12, current: 3 });

        // Capture shim is idempotent.
        let shim = devtools_capture_shim_script();
        assert!(shim.contains("__astralisDevTools"));
        assert!(shim.contains("unhandledrejection"));
        assert!(shim.contains("XMLHttpRequest"));

        // View source parser.
        let src = parse_page_source_result(&JSValue::String(
            r#"{"url":"https://servo.org","html":"<html></html>"}"#.to_string(),
        ))
        .unwrap();
        assert_eq!(src.0, "https://servo.org");
        assert_eq!(src.1, "<html></html>");

        // Formatting helpers.
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(short_url_name("https://example.com/assets/main.js?v=1"), "main.js?v=1");
    }

    #[test]
    fn builds_and_parses_element_path_at_point_script() {
        let js = build_element_path_at_point_script(128.5, 240.25);
        assert!(js.contains("document.elementFromPoint(128.50, 240.25)"));
        assert!(js.contains("__astralis_devtools_overlay"));
        assert!(js.contains("highlightElement"));

        // Non-finite coordinates are sanitized to 0.00.
        let safe_js = build_element_path_at_point_script(f32::NAN, f32::INFINITY);
        assert!(safe_js.contains("document.elementFromPoint(0.00, 0.00)"));

        assert_eq!(
            parse_element_path_json(r#"{"path":"0.1.3.2"}"#).as_deref(),
            Some("0.1.3.2")
        );
        assert_eq!(parse_element_path_json(r#"{"path":null}"#), None);
        assert_eq!(parse_element_path_json(r#"{"path":""}"#), None);
        assert_eq!(parse_element_path_json("invalid"), None);
    }

    #[test]
    fn builds_and_parses_save_page_script_for_json_text_and_html() {
        let js = build_save_page_script();
        assert!(js.contains("document.contentType"));
        assert!(js.contains("raw-view"));
        assert!(js.contains("isRawDownload"));

        let json_snap = parse_save_page_result(&JSValue::String(
            r#"{"url":"https://example.org/data.json","content":"{\"ok\":true}","contentType":"application/json","extension":"json","isRawDownload":true}"#.to_string(),
        ))
        .expect("valid raw JSON save snapshot");
        assert!(json_snap.is_raw_download);
        assert_eq!(json_snap.extension, "json");
        assert_eq!(json_snap.content_type, "application/json");
        assert_eq!(json_snap.content, r#"{"ok":true}"#);

        let html_snap = parse_save_page_result(&JSValue::String(
            r#"{"url":"https://example.org/","content":"<!DOCTYPE html>\n<html></html>","contentType":"text/html","extension":"html","isRawDownload":false}"#.to_string(),
        ))
        .expect("valid HTML save snapshot");
        assert!(!html_snap.is_raw_download);
        assert_eq!(html_snap.extension, "html");
    }
}
