//! JavaScript `chrome.*` and `browser.*` WebExtension API shim generator.
//!
//! Produces a clean, standards-friendly JavaScript bridge supporting both:
//! - Manifest v2 callback-style calls (e.g. `chrome.storage.local.get("k", cb)`)
//! - Manifest v3 / Firefox Promise-style calls (e.g. `await browser.storage.local.get("k")`)
//!
//! Calls are routed over the Astralis embedder bridge (`window.__astralisExtSend`) with a
//! custom-protocol `fetch` fallback (`<scheme>://<ext_id>/__astralis_api__`) and DOM event
//! fallback for test harnesses.

use crate::manifest::{ExecutionWorld, ExtensionManifest};

/// Default custom scheme used for extension URLs when none is overridden.
pub const DEFAULT_EXTENSION_SCHEME: &str = "chrome-extension";

/// Alternate Astralis-branded custom scheme also accepted by the resource resolver.
pub const ASTRALIS_EXTENSION_SCHEME: &str = "astralis-extension";

/// Safely serializes a JSON value for embedding inside a JavaScript `<script>` or bundle.
///
/// Escapes `<`, `>`, `&`, U+2028, and U+2029 so embedded JSON can never prematurely close
/// a `<script>` tag or break JS string literals.
fn safe_js_json(value: &serde_json::Value) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_string());
    raw.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Safely serializes a Rust `&str` as a JavaScript string literal.
fn safe_js_string(s: &str) -> String {
    safe_js_json(&serde_json::Value::String(s.to_string()))
}

/// Generates a JS expression `(function() { ... return api; })()` that constructs the
/// `chrome` / `browser` API object for `extension_id`.
pub fn generate_api_factory(
    extension_id: &str,
    manifest: &ExtensionManifest,
    scheme: &str,
) -> String {
    let ext_id_js = safe_js_string(extension_id);
    let scheme_js = safe_js_string(scheme);
    let manifest_js = safe_js_json(&manifest.raw_json);
    let base_url_js = safe_js_string(&format!("{scheme}://{extension_id}/"));

    format!(
        r#"(function() {{
  "use strict";
  const __EXT_ID = {ext_id_js};
  const __SCHEME = {scheme_js};
  const __BASE_URL = {base_url_js};
  const __MANIFEST_JSON = {manifest_js};

  let __lastError = null;

  function __cloneManifest() {{
    return JSON.parse(JSON.stringify(__MANIFEST_JSON));
  }}

  function __createEvent() {{
    const listeners = [];
    return {{
      addListener(fn) {{
        if (typeof fn === "function" && listeners.indexOf(fn) === -1) {{
          listeners.push(fn);
        }}
      }},
      removeListener(fn) {{
        const idx = listeners.indexOf(fn);
        if (idx !== -1) listeners.splice(idx, 1);
      }},
      hasListener(fn) {{
        return listeners.indexOf(fn) !== -1;
      }},
      hasListeners() {{
        return listeners.length > 0;
      }},
      __dispatch(...args) {{
        for (const fn of listeners.slice()) {{
          try {{
            fn(...args);
          }} catch (err) {{
            if (typeof console !== "undefined" && console.error) {{
              console.error("[AstralisExt:" + __EXT_ID + "] listener error:", err);
            }}
          }}
        }}
      }}
    }};
  }}

  async function __transport(method, params) {{
    if (typeof globalThis !== "undefined" && typeof globalThis.__astralisExtSend === "function") {{
      const res = await globalThis.__astralisExtSend(__EXT_ID, method, params);
      if (typeof res === "string") {{
        return JSON.parse(res);
      }}
      return res;
    }}
    if (typeof fetch === "function") {{
      try {{
        const resp = await fetch(__BASE_URL + "__astralis_api__", {{
          method: "POST",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ extensionId: __EXT_ID, method, params }})
        }});
        if (!resp.ok) {{
          throw new Error("Extension API HTTP " + resp.status);
        }}
        return await resp.json();
      }} catch (fetchErr) {{
        if (typeof CustomEvent === "function" && typeof globalThis !== "undefined" && typeof globalThis.dispatchEvent === "function") {{
          globalThis.dispatchEvent(new CustomEvent("astralis-extension-api", {{
            detail: {{ extensionId: __EXT_ID, method, params }}
          }}));
        }}
        throw fetchErr;
      }}
    }}
    throw new Error("Astralis extension IPC bridge is unavailable");
  }}

  function __invoke(method, params, callback) {{
    const promise = __transport(method, params === undefined ? null : params);
    if (typeof callback === "function") {{
      promise.then(
        (result) => {{
          __lastError = null;
          callback(result);
        }},
        (err) => {{
          __lastError = {{ message: err && err.message ? String(err.message) : String(err) }};
          try {{
            callback(undefined);
          }} finally {{
            __lastError = null;
          }}
        }}
      );
      return undefined;
    }}
    return promise;
  }}

  const __storageOnChanged = __createEvent();

  function __makeStorageArea(areaName) {{
    return {{
      get(keys, callback) {{
        if (typeof keys === "function") {{
          callback = keys;
          keys = null;
        }}
        return __invoke("storage." + areaName + ".get", {{ keys: keys === undefined ? null : keys }}, callback);
      }},
      set(items, callback) {{
        return __invoke("storage." + areaName + ".set", {{ items: items || {{}} }}, callback);
      }},
      remove(keys, callback) {{
        return __invoke("storage." + areaName + ".remove", {{ keys }}, callback);
      }},
      clear(callback) {{
        return __invoke("storage." + areaName + ".clear", {{}}, callback);
      }}
    }};
  }}

  const __actionApi = {{
    setTitle(details, callback) {{
      return __invoke("action.setTitle", details || {{}}, callback);
    }},
    getTitle(details, callback) {{
      if (typeof details === "function") {{
        callback = details;
        details = {{}};
      }}
      return __invoke("action.getTitle", details || {{}}, callback);
    }},
    setBadgeText(details, callback) {{
      return __invoke("action.setBadgeText", details || {{}}, callback);
    }},
    getBadgeText(details, callback) {{
      if (typeof details === "function") {{
        callback = details;
        details = {{}};
      }}
      return __invoke("action.getBadgeText", details || {{}}, callback);
    }},
    setBadgeBackgroundColor(details, callback) {{
      return __invoke("action.setBadgeBackgroundColor", details || {{}}, callback);
    }},
    getBadgeBackgroundColor(details, callback) {{
      if (typeof details === "function") {{
        callback = details;
        details = {{}};
      }}
      return __invoke("action.getBadgeBackgroundColor", details || {{}}, callback);
    }},
    onClicked: __createEvent()
  }};

  const __runtime = {{
    id: __EXT_ID,
    get lastError() {{
      return __lastError;
    }},
    getManifest() {{
      return __cloneManifest();
    }},
    getURL(path) {{
      const clean = String(path || "").replace(/^\/+/, "");
      return __SCHEME + "://" + __EXT_ID + "/" + clean;
    }},
    sendMessage(extIdOrMessage, messageOrOptions, optionsOrCallback, maybeCallback) {{
      let targetExtensionId = null;
      let message = extIdOrMessage;
      let callback = null;
      if (typeof extIdOrMessage === "string" && messageOrOptions !== undefined && typeof messageOrOptions !== "function") {{
        targetExtensionId = extIdOrMessage;
        message = messageOrOptions;
        callback = typeof optionsOrCallback === "function" ? optionsOrCallback : (typeof maybeCallback === "function" ? maybeCallback : null);
      }} else {{
        callback = typeof messageOrOptions === "function" ? messageOrOptions : (typeof optionsOrCallback === "function" ? optionsOrCallback : null);
      }}
      return __invoke("runtime.sendMessage", {{ extensionId: targetExtensionId, message }}, callback);
    }},
    onMessage: __createEvent()
  }};

  const __api = {{
    runtime: __runtime,
    storage: {{
      local: __makeStorageArea("local"),
      sync: __makeStorageArea("sync"),
      session: __makeStorageArea("session"),
      onChanged: __storageOnChanged
    }},
    action: __actionApi,
    browserAction: __actionApi,
    declarativeNetRequest: {{
      updateDynamicRules(options, callback) {{
        return __invoke("declarativeNetRequest.updateDynamicRules", options || {{}}, callback);
      }},
      getDynamicRules(filter, callback) {{
        if (typeof filter === "function") {{
          callback = filter;
          filter = {{}};
        }}
        return __invoke("declarativeNetRequest.getDynamicRules", filter || {{}}, callback);
      }},
      updateSessionRules(options, callback) {{
        return __invoke("declarativeNetRequest.updateSessionRules", options || {{}}, callback);
      }},
      getSessionRules(filter, callback) {{
        if (typeof filter === "function") {{
          callback = filter;
          filter = {{}};
        }}
        return __invoke("declarativeNetRequest.getSessionRules", filter || {{}}, callback);
      }},
      updateEnabledRulesets(options, callback) {{
        return __invoke("declarativeNetRequest.updateEnabledRulesets", options || {{}}, callback);
      }},
      getEnabledRulesets(callback) {{
        return __invoke("declarativeNetRequest.getEnabledRulesets", {{}}, callback);
      }}
    }},
    permissions: {{
      contains(permissions, callback) {{
        return __invoke("permissions.contains", permissions || {{}}, callback);
      }},
      getAll(callback) {{
        return __invoke("permissions.getAll", {{}}, callback);
      }}
    }},
    alarms: {{
      create(nameOrInfo, alarmInfo) {{
        let payload;
        if (typeof nameOrInfo === "string") {{
          payload = {{ name: nameOrInfo, alarmInfo: alarmInfo || {{}} }};
        }} else {{
          payload = {{ name: "", alarmInfo: nameOrInfo || {{}} }};
        }}
        return __invoke("alarms.create", payload, null);
      }},
      get(name, callback) {{
        if (typeof name === "function") {{
          callback = name;
          name = "";
        }}
        return __invoke("alarms.get", {{ name: name || "" }}, callback);
      }},
      getAll(callback) {{
        return __invoke("alarms.getAll", {{}}, callback);
      }},
      clear(name, callback) {{
        if (typeof name === "function") {{
          callback = name;
          name = "";
        }}
        return __invoke("alarms.clear", {{ name: name || "" }}, callback);
      }},
      clearAll(callback) {{
        return __invoke("alarms.clearAll", {{}}, callback);
      }},
      onAlarm: __createEvent()
    }},
    tabs: {{
      query(queryInfo, callback) {{
        if (typeof queryInfo === "function") {{
          callback = queryInfo;
          queryInfo = {{}};
        }}
        return __invoke("tabs.query", queryInfo || {{}}, callback);
      }},
      get(tabId, callback) {{
        return __invoke("tabs.get", {{ tabId }}, callback);
      }},
      create(createProperties, callback) {{
        return __invoke("tabs.create", createProperties || {{}}, callback);
      }},
      update(tabIdOrProps, updatePropsOrCb, maybeCb) {{
        let tabId = null;
        let props = {{}};
        let callback = null;
        if (typeof tabIdOrProps === "number") {{
          tabId = tabIdOrProps;
          props = updatePropsOrCb || {{}};
          callback = typeof maybeCb === "function" ? maybeCb : null;
        }} else {{
          props = tabIdOrProps || {{}};
          callback = typeof updatePropsOrCb === "function" ? updatePropsOrCb : null;
        }}
        return __invoke("tabs.update", {{ tabId, updateProperties: props }}, callback);
      }},
      remove(tabIds, callback) {{
        const ids = Array.isArray(tabIds) ? tabIds : [tabIds];
        return __invoke("tabs.remove", {{ tabIds: ids }}, callback);
      }}
    }}
  }};

  return __api;
}})()"#
    )
}

/// Generates a standalone shim script that installs `globalThis.chrome` and `globalThis.browser`
/// for privileged extension pages (popups, options pages, background pages, service workers).
pub fn generate_extension_page_shim(
    extension_id: &str,
    manifest: &ExtensionManifest,
    scheme: &str,
) -> String {
    let factory = generate_api_factory(extension_id, manifest, scheme);
    format!(
        "/* Astralis WebExtension API Shim ({extension_id}) */\n(function() {{\n  const __api = {factory};\n  globalThis.chrome = __api;\n  globalThis.browser = __api;\n}})();\n"
    )
}

/// Combines the generated `chrome` / `browser` shim (for [`ExecutionWorld::Isolated`]) with
/// an extension's content script sources into a single runnable JavaScript bundle.
///
/// - For [`ExecutionWorld::Isolated`]: binds `chrome` and `browser` inside a private IIFE
///   scope so multiple extensions do not collide and host page scripts cannot access
///   extension APIs via `window.chrome`.
/// - For [`ExecutionWorld::Main`]: omits privileged `chrome` / `browser` bindings per the
///   Chrome MV3 `world: "MAIN"` security specification.
pub fn build_content_script_bundle(
    extension_id: &str,
    manifest: &ExtensionManifest,
    scheme: &str,
    world: ExecutionWorld,
    scripts: &[(String, String)],
) -> String {
    if scripts.is_empty() {
        return String::new();
    }

    let mut body = String::new();
    for (filename, source) in scripts {
        body.push_str(&format!("\n// --- {filename} ---\n"));
        body.push_str(source);
        if !source.ends_with('\n') {
            body.push('\n');
        }
    }

    match world {
        ExecutionWorld::Isolated => {
            let factory = generate_api_factory(extension_id, manifest, scheme);
            format!(
                "/* Astralis Content Script Bundle ({extension_id}, world=ISOLATED) */\n(function() {{\n  const __astralisApi = {factory};\n  (function(chrome, browser) {{\n{body}\n  }})(__astralisApi, __astralisApi);\n}})();\n"
            )
        }
        ExecutionWorld::Main => {
            format!(
                "/* Astralis Content Script Bundle ({extension_id}, world=MAIN) */\n(function() {{\n{body}\n}})();\n"
            )
        }
    }
}
