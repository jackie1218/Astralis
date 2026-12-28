use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use astralis_extensions::*;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tempfile::TempDir;
use url::Url;

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/extensions")
        .join(name)
}

struct MockTabHost {
    tabs: Mutex<Vec<TabInfo>>,
    next_id: Mutex<u64>,
    messages: Mutex<Vec<(String, Option<String>, Value)>>,
    action_updates: Mutex<Vec<(String, Option<u64>, ActionState)>>,
}

impl MockTabHost {
    fn new(initial_tabs: Vec<TabInfo>) -> Self {
        let max_id = initial_tabs.iter().map(|t| t.id).max().unwrap_or(0);
        Self {
            tabs: Mutex::new(initial_tabs),
            next_id: Mutex::new(max_id + 1),
            messages: Mutex::new(Vec::new()),
            action_updates: Mutex::new(Vec::new()),
        }
    }
}

impl ExtensionHostDelegate for MockTabHost {
    fn query_tabs(&self, query: &TabQuery) -> Result<Vec<TabInfo>> {
        let tabs = self.tabs.lock();
        let out = tabs
            .iter()
            .filter(|t| {
                if let Some(active) = query.active
                    && t.active != active
                {
                    return false;
                }
                if let Some(pinned) = query.pinned
                    && t.pinned != pinned
                {
                    return false;
                }
                if let Some(incognito) = query.incognito
                    && t.incognito != incognito
                {
                    return false;
                }
                if let Some(ref patterns) = query.url {
                    let Some(ref u_str) = t.url else {
                        return false;
                    };
                    let Ok(parsed_url) = Url::parse(u_str) else {
                        return false;
                    };
                    let any_match = patterns
                        .iter()
                        .filter_map(|p| MatchPattern::parse(p).ok())
                        .any(|pat| pat.matches(&parsed_url));
                    if !any_match {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        Ok(out)
    }

    fn get_tab(&self, tab_id: u64) -> Result<Option<TabInfo>> {
        Ok(self.tabs.lock().iter().find(|t| t.id == tab_id).cloned())
    }

    fn create_tab(&self, props: TabCreateProperties) -> Result<TabInfo> {
        let mut next = self.next_id.lock();
        let id = *next;
        *next += 1;
        let mut tabs = self.tabs.lock();
        let tab = TabInfo {
            id,
            window_id: props.window_id.unwrap_or(1),
            index: props.index.unwrap_or(tabs.len()),
            url: props.url,
            title: Some("New Tab".into()),
            active: props.active.unwrap_or(true),
            pinned: props.pinned.unwrap_or(false),
            incognito: props.incognito.unwrap_or(false),
            status: Some("loading".into()),
        };
        tabs.push(tab.clone());
        Ok(tab)
    }

    fn update_tab(&self, tab_id: Option<u64>, props: TabUpdateProperties) -> Result<TabInfo> {
        let mut tabs = self.tabs.lock();
        let target = match tab_id {
            Some(id) => tabs.iter_mut().find(|t| t.id == id),
            None => tabs.iter_mut().find(|t| t.active),
        }
        .ok_or_else(|| ExtensionError::ApiError("tab not found".into()))?;

        if let Some(url) = props.url {
            target.url = Some(url);
        }
        if let Some(active) = props.active {
            target.active = active;
        }
        if let Some(pinned) = props.pinned {
            target.pinned = pinned;
        }
        Ok(target.clone())
    }

    fn remove_tabs(&self, tab_ids: &[u64]) -> Result<()> {
        let mut tabs = self.tabs.lock();
        tabs.retain(|t| !tab_ids.contains(&t.id));
        Ok(())
    }

    fn on_runtime_message(
        &self,
        from_extension_id: &str,
        target_extension_id: Option<&str>,
        message: Value,
    ) -> Result<Value> {
        self.messages.lock().push((
            from_extension_id.to_string(),
            target_extension_id.map(String::from),
            message.clone(),
        ));
        Ok(json!({ "ack": true, "echo": message }))
    }

    fn on_action_updated(&self, extension_id: &str, tab_id: Option<u64>, state: &ActionState) {
        self.action_updates
            .lock()
            .push((extension_id.to_string(), tab_id, state.clone()));
    }
}

#[test]
fn load_sample_mv2_and_mv3_fixtures_and_verify_injections_dnr_and_war() {
    let registry = ExtensionRegistry::new();

    let mv2_id = registry
        .install_unpacked(&fixture_dir("sample-mv2"))
        .expect("sample-mv2 installs cleanly");
    let mv3_id = registry
        .install_unpacked(&fixture_dir("sample-mv3"))
        .expect("sample-mv3 installs cleanly");

    assert!(is_valid_extension_id(&mv2_id));
    assert!(is_valid_extension_id(&mv3_id));
    assert_ne!(mv2_id, mv3_id);

    let list = registry.list_extensions();
    assert_eq!(list.len(), 2);

    // 1. Content script injections ordered by run_at (MV2 document_end before MV3 document_idle)
    let page_url = Url::parse("https://docs.example.com/welcome").unwrap();
    let injections = registry.injections_for_url(&page_url, false);
    assert_eq!(injections.len(), 2);
    assert_eq!(injections[0].extension_id, mv2_id);
    assert_eq!(injections[0].run_at, RunAt::DocumentEnd);
    assert!(injections[0].js.contains("data-astralis-mv2"));
    assert!(injections[0].js.contains("browserAction"));
    assert!(injections[0].css[0].contains("--astralis-mv2-css"));

    assert_eq!(injections[1].extension_id, mv3_id);
    assert_eq!(injections[1].run_at, RunAt::DocumentIdle);
    assert!(injections[1].js.contains("data-astralis-mv3"));
    assert!(injections[1].css[0].contains("--astralis-mv3-css"));

    // Excluded domain receives zero injections
    let excluded_url = Url::parse("https://sub.excluded.example/page").unwrap();
    assert!(registry.injections_for_url(&excluded_url, false).is_empty());

    // Subframe receives zero injections because both fixtures declare all_frames: false
    assert!(
        registry
            .injections_for_url_in_frame(&page_url, false, false)
            .is_empty()
    );

    // 2. MV3 static declarativeNetRequest rules
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/blocked-by-mv3").unwrap(),
                ResourceType::Xmlhttprequest,
            ),
            false
        ),
        NetworkRuleOutcome::Block
    );
    // Higher-priority allow rule overrides block rule
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/blocked-by-mv3/allowed").unwrap(),
                ResourceType::Xmlhttprequest,
            ),
            false
        ),
        NetworkRuleOutcome::Allow
    );
    // UpgradeScheme rule
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("http://upgrade.example.com/index.html").unwrap(),
                ResourceType::MainFrame,
            ),
            false
        ),
        NetworkRuleOutcome::UpgradeScheme(
            Url::parse("https://upgrade.example.com/index.html").unwrap()
        )
    );
    // ModifyHeaders rule
    match registry.evaluate_network_request(
        &RequestContext::new(
            Url::parse("https://example.com/headers-test").unwrap(),
            ResourceType::Xmlhttprequest,
        ),
        false,
    ) {
        NetworkRuleOutcome::ModifyHeaders {
            request_headers,
            response_headers,
        } => {
            assert_eq!(request_headers.len(), 2);
            assert_eq!(response_headers.len(), 1);
            assert_eq!(request_headers[0].header, "X-Astralis-Ext");
            assert_eq!(response_headers[0].header, "X-Astralis-Response");
        }
        other => panic!("expected ModifyHeaders, got {other:?}"),
    }
    // Redirect rule
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/redirect-me").unwrap(),
                ResourceType::MainFrame,
            ),
            false
        ),
        NetworkRuleOutcome::Redirect(
            Url::parse("https://example.com/redirected-by-mv3").unwrap()
        )
    );

    // 3. web_accessible_resources origin enforcement
    let allowed_origin = Url::parse("https://sub.example.com/page").unwrap();
    let denied_origin = Url::parse("https://untrusted.org/page").unwrap();

    // MV3 web_accessible.txt allowed from https://sub.example.com/*
    let res = registry
        .resolve_extension_resource(
            "chrome-extension",
            &mv3_id,
            "web_accessible.txt",
            Some(&allowed_origin),
        )
        .expect("allowed web origin can load web_accessible.txt");
    assert_eq!(
        String::from_utf8(res.bytes).unwrap().trim(),
        "Astralis MV3 web-accessible resource payload."
    );
    assert_eq!(res.mime_type, "text/plain; charset=utf-8");
    assert_eq!(res.csp, "script-src 'self'; object-src 'self'");

    // Also works with astralis-extension:// scheme
    assert!(
        registry
            .resolve_extension_resource(
                "astralis-extension",
                &mv3_id,
                "/web_accessible.txt",
                Some(&allowed_origin),
            )
            .is_ok()
    );

    // Disallowed web origin rejected
    assert!(matches!(
        registry.resolve_extension_resource(
            "chrome-extension",
            &mv3_id,
            "web_accessible.txt",
            Some(&denied_origin),
        ),
        Err(ExtensionError::AccessDenied(_))
    ));

    // Non-WAR file (sw.js) rejected even from allowed web origin
    assert!(matches!(
        registry.resolve_extension_resource(
            "chrome-extension",
            &mv3_id,
            "sw.js",
            Some(&allowed_origin),
        ),
        Err(ExtensionError::AccessDenied(_))
    ));

    // Same-extension origin (None or chrome-extension://<mv3_id>/) CAN load sw.js
    let self_origin = Url::parse(&format!("chrome-extension://{mv3_id}/popup.html")).unwrap();
    assert!(
        registry
            .resolve_extension_resource("chrome-extension", &mv3_id, "sw.js", None)
            .is_ok()
    );
    assert!(
        registry
            .resolve_extension_resource("chrome-extension", &mv3_id, "sw.js", Some(&self_origin))
            .is_ok()
    );

    // Path traversal rejected
    assert!(matches!(
        registry.resolve_extension_resource("chrome-extension", &mv3_id, "../secret", None),
        Err(ExtensionError::PathTraversal(_))
    ));

    // MV2 flat WAR allows popup.html from any web origin, blocks background.js
    assert!(
        registry
            .resolve_extension_resource(
                "chrome-extension",
                &mv2_id,
                "popup.html",
                Some(&denied_origin),
            )
            .is_ok()
    );
    assert!(matches!(
        registry.resolve_extension_resource(
            "chrome-extension",
            &mv2_id,
            "background.js",
            Some(&denied_origin),
        ),
        Err(ExtensionError::AccessDenied(_))
    ));

    // Disabling extension stops injections, DNR, resource resolution, and API calls
    registry.set_enabled(&mv3_id, false).unwrap();
    assert!(matches!(
        registry.resolve_extension_resource("chrome-extension", &mv3_id, "popup.html", None),
        Err(ExtensionError::AccessDenied(_))
    ));
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/blocked-by-mv3").unwrap(),
                ResourceType::Xmlhttprequest,
            ),
            false
        ),
        NetworkRuleOutcome::Allow
    );
}

#[test]
fn incognito_gating_default_off_opt_in_not_allowed_and_split_storage() {
    let registry = ExtensionRegistry::new();
    let mv3_id = registry
        .install_unpacked(&fixture_dir("sample-mv3"))
        .unwrap();

    // Default is false
    assert!(!registry.is_allowed_in_incognito(&mv3_id).unwrap());

    let page = Url::parse("https://example.com/").unwrap();
    let blocked = RequestContext::new(
        Url::parse("https://example.com/blocked-by-mv3").unwrap(),
        ResourceType::Xmlhttprequest,
    );

    // Blocked in incognito before opt-in
    assert!(registry.injections_for_url(&page, true).is_empty());
    assert_eq!(
        registry.evaluate_network_request(&blocked, true),
        NetworkRuleOutcome::Allow
    );
    assert!(matches!(
        registry.handle_api_call(&mv3_id, "runtime.getManifest", Value::Null, true),
        Err(ExtensionError::IncognitoNotAllowed(_))
    ));

    // Opt in -> active in incognito!
    registry.set_allow_in_incognito(&mv3_id, true).unwrap();
    assert_eq!(registry.injections_for_url(&page, true).len(), 1);
    assert_eq!(
        registry.evaluate_network_request(&blocked, true),
        NetworkRuleOutcome::Block
    );

    // sample-mv3 uses `incognito: "split"` -> incognito storage is isolated from normal mode!
    registry
        .handle_api_call(
            &mv3_id,
            "storage.local.set",
            json!({ "items": { "mode": "normal" } }),
            false,
        )
        .unwrap();
    registry
        .handle_api_call(
            &mv3_id,
            "storage.local.set",
            json!({ "items": { "mode": "incognito-secret" } }),
            true,
        )
        .unwrap();

    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "storage.local.get", json!("mode"), false)
            .unwrap(),
        json!({ "mode": "normal" })
    );
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "storage.local.get", json!("mode"), true)
            .unwrap(),
        json!({ "mode": "incognito-secret" })
    );

    // Closing incognito clears split incognito storage without touching normal storage
    registry.clear_incognito_session_state();
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "storage.local.get", json!("mode"), true)
            .unwrap(),
        json!({})
    );
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "storage.local.get", json!("mode"), false)
            .unwrap(),
        json!({ "mode": "normal" })
    );

    // Extension declaring `incognito: "not_allowed"` MUST refuse opt-in!
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("manifest.json"),
        json!({
            "manifest_version": 3,
            "name": "No Incognito Ext",
            "version": "1.0",
            "incognito": "not_allowed"
        })
        .to_string(),
    )
    .unwrap();
    let no_inc_id = registry.install_unpacked(tmp.path()).unwrap();
    assert!(matches!(
        registry.set_allow_in_incognito(&no_inc_id, true),
        Err(ExtensionError::IncognitoNotAllowed(_))
    ));
    assert!(!registry.is_allowed_in_incognito(&no_inc_id).unwrap());
}

#[test]
fn permission_enforcement_rejects_unauthorized_api_calls() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("manifest.json"),
        json!({
            "manifest_version": 3,
            "name": "Zero Perms Ext",
            "version": "1.0"
        })
        .to_string(),
    )
    .unwrap();

    let registry = ExtensionRegistry::new();
    let id = registry.install_unpacked(tmp.path()).unwrap();

    // runtime.* and permissions.* are allowed without special permissions
    assert!(
        registry
            .handle_api_call(&id, "runtime.getManifest", Value::Null, false)
            .is_ok()
    );
    assert!(
        registry
            .handle_api_call(&id, "permissions.getAll", Value::Null, false)
            .is_ok()
    );

    // storage, dnr, alarms, tabs, and undeclared action are all rejected!
    for (method, params, expected_perm) in [
        ("storage.local.get", Value::Null, "storage"),
        ("storage.sync.set", json!({"a": 1}), "storage"),
        ("storage.session.clear", Value::Null, "storage"),
        ("declarativeNetRequest.getDynamicRules", Value::Null, "declarativeNetRequest"),
        ("declarativeNetRequest.updateSessionRules", json!({}), "declarativeNetRequest"),
        ("alarms.create", json!({"name": "a", "delayInMinutes": 1}), "alarms"),
        ("tabs.query", json!({}), "tabs"),
        ("tabs.create", json!({"url": "https://example.com"}), "tabs"),
        ("action.setBadgeText", json!({"text": "1"}), "action"),
    ] {
        let err = registry
            .handle_api_call(&id, method, params, false)
            .expect_err(&format!("{method} must be rejected without permission"));
        match err {
            ExtensionError::PermissionDenied { permission, .. } => {
                assert_eq!(permission, expected_perm);
            }
            other => panic!("expected PermissionDenied({expected_perm}), got {other:?}"),
        }
    }
}

#[test]
fn full_api_dispatch_storage_action_dnr_permissions_alarms_and_tabs() {
    let tmp_storage = TempDir::new().unwrap();
    let host = Arc::new(MockTabHost::new(vec![
        TabInfo {
            id: 1,
            window_id: 1,
            index: 0,
            url: Some("https://example.com/a".into()),
            title: Some("Example A".into()),
            active: true,
            pinned: false,
            incognito: false,
            status: Some("complete".into()),
        },
        TabInfo {
            id: 2,
            window_id: 2,
            index: 0,
            url: Some("https://secret.example.com/".into()),
            title: Some("Private Tab".into()),
            active: true,
            pinned: false,
            incognito: true,
            status: Some("complete".into()),
        },
    ]));

    let registry = ExtensionRegistry::new()
        .with_host_delegate(host.clone())
        .with_storage_backend(Arc::new(FileStorageBackend::new(tmp_storage.path())));

    let mv2_id = registry
        .install_unpacked(&fixture_dir("sample-mv2"))
        .unwrap();
    let mv3_id = registry
        .install_unpacked(&fixture_dir("sample-mv3"))
        .unwrap();

    // --- runtime.getManifest, getURL, sendMessage ---
    let manifest_val = registry
        .handle_api_call(&mv3_id, "runtime.getManifest", Value::Null, false)
        .unwrap();
    assert_eq!(manifest_val["manifest_version"], 3);

    let url_val = registry
        .handle_api_call(&mv3_id, "runtime.getURL", json!({"path": "/web_accessible.txt"}), false)
        .unwrap();
    assert_eq!(
        url_val.as_str().unwrap(),
        format!("chrome-extension://{mv3_id}/web_accessible.txt")
    );

    let msg_resp = registry
        .handle_api_call(
            &mv3_id,
            "runtime.sendMessage",
            json!({ "message": { "hello": "world" } }),
            false,
        )
        .unwrap();
    assert_eq!(msg_resp["ack"], true);
    assert_eq!(msg_resp["echo"]["hello"], "world");

    // --- storage.local, sync, session + isolation + persistence ---
    registry
        .handle_api_call(
            &mv3_id,
            "storage.local.set",
            json!({ "items": { "k1": "v1", "k2": 42 } }),
            false,
        )
        .unwrap();
    registry
        .handle_api_call(
            &mv3_id,
            "storage.sync.set",
            json!({ "theme": "dark" }),
            false,
        )
        .unwrap();
    registry
        .handle_api_call(
            &mv3_id,
            "storage.session.set",
            json!({ "ephemeral": true }),
            false,
        )
        .unwrap();

    // MV2 extension cannot see MV3 extension's storage (strict per-extension isolation)
    assert_eq!(
        registry
            .handle_api_call(&mv2_id, "storage.local.get", Value::Null, false)
            .unwrap(),
        json!({})
    );

    // Defaults object fills missing keys without overwriting existing ones
    assert_eq!(
        registry
            .handle_api_call(
                &mv3_id,
                "storage.local.get",
                json!({ "keys": { "k1": "default", "missing": "fallback" } }),
                false,
            )
            .unwrap(),
        json!({ "k1": "v1", "missing": "fallback" })
    );

    // Reload into a fresh registry using the same FileStorageBackend: local & sync survive, session does NOT!
    let registry_reloaded = ExtensionRegistry::new()
        .with_storage_backend(Arc::new(FileStorageBackend::new(tmp_storage.path())));
    let mv3_id_2 = registry_reloaded
        .install_unpacked(&fixture_dir("sample-mv3"))
        .unwrap();
    assert_eq!(mv3_id_2, mv3_id);
    assert_eq!(
        registry_reloaded
            .handle_api_call(&mv3_id, "storage.local.get", json!("k1"), false)
            .unwrap(),
        json!({ "k1": "v1" })
    );
    assert_eq!(
        registry_reloaded
            .handle_api_call(&mv3_id, "storage.sync.get", json!("theme"), false)
            .unwrap(),
        json!({ "theme": "dark" })
    );
    assert_eq!(
        registry_reloaded
            .handle_api_call(&mv3_id, "storage.session.get", Value::Null, false)
            .unwrap(),
        json!({})
    );

    // Remove & clear
    registry
        .handle_api_call(&mv3_id, "storage.local.remove", json!({"keys": ["k1"]}), false)
        .unwrap();
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "storage.local.get", Value::Null, false)
            .unwrap(),
        json!({ "k2": 42 })
    );
    registry
        .handle_api_call(&mv3_id, "storage.local.clear", Value::Null, false)
        .unwrap();
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "storage.local.get", Value::Null, false)
            .unwrap(),
        json!({})
    );

    // --- action.* and MV2 browserAction.* aliases ---
    registry
        .handle_api_call(&mv2_id, "browserAction.setTitle", json!({"title": "MV2 Live"}), false)
        .unwrap();
    registry
        .handle_api_call(&mv2_id, "browserAction.setBadgeText", json!({"text": "9+"}), false)
        .unwrap();
    registry
        .handle_api_call(
            &mv2_id,
            "browserAction.setBadgeBackgroundColor",
            json!({"color": "#FF5500"}),
            false,
        )
        .unwrap();
    registry
        .handle_api_call(
            &mv2_id,
            "action.setBadgeText",
            json!({"text": "T1", "tabId": 1}),
            false,
        )
        .unwrap();

    assert_eq!(
        registry
            .handle_api_call(&mv2_id, "browserAction.getTitle", json!({}), false)
            .unwrap(),
        json!("MV2 Live")
    );
    assert_eq!(
        registry
            .handle_api_call(&mv2_id, "action.getBadgeText", json!({}), false)
            .unwrap(),
        json!("9+")
    );
    assert_eq!(
        registry
            .handle_api_call(&mv2_id, "action.getBadgeText", json!({"tabId": 1}), false)
            .unwrap(),
        json!("T1")
    );
    assert_eq!(
        registry
            .handle_api_call(&mv2_id, "action.getBadgeBackgroundColor", json!({}), false)
            .unwrap(),
        json!([255, 85, 0, 255])
    );

    // --- declarativeNetRequest dynamic + session APIs ---
    registry
        .handle_api_call(
            &mv3_id,
            "declarativeNetRequest.updateDynamicRules",
            json!({
                "addRules": [{
                    "id": 100,
                    "priority": 15,
                    "action": { "type": "block" },
                    "condition": { "urlFilter": "/dynamic-block" }
                }]
            }),
            false,
        )
        .unwrap();
    let dyn_rules = registry
        .handle_api_call(&mv3_id, "declarativeNetRequest.getDynamicRules", Value::Null, false)
        .unwrap();
    assert_eq!(dyn_rules.as_array().unwrap().len(), 1);
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/dynamic-block").unwrap(),
                ResourceType::Script,
            ),
            false,
        ),
        NetworkRuleOutcome::Block
    );

    registry
        .handle_api_call(
            &mv3_id,
            "declarativeNetRequest.updateSessionRules",
            json!({
                "addRules": [{
                    "id": 200,
                    "priority": 25,
                    "action": { "type": "allow" },
                    "condition": { "urlFilter": "/dynamic-block" }
                }]
            }),
            false,
        )
        .unwrap();
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/dynamic-block").unwrap(),
                ResourceType::Script,
            ),
            false,
        ),
        NetworkRuleOutcome::Allow
    );

    // --- permissions.getAll & permissions.contains ---
    assert_eq!(
        registry
            .handle_api_call(
                &mv2_id,
                "permissions.contains",
                json!({
                    "permissions": ["storage", "tabs"],
                    "origins": ["https://sub.example.com/foo"]
                }),
                false,
            )
            .unwrap(),
        json!(true)
    );
    assert_eq!(
        registry
            .handle_api_call(
                &mv2_id,
                "permissions.contains",
                json!({ "origins": ["https://other.org/*"] }),
                false,
            )
            .unwrap(),
        json!(false)
    );

    // --- alarms.* + poll_due_alarms ---
    registry
        .handle_api_call(
            &mv3_id,
            "alarms.create",
            json!({ "name": "one-shot", "alarmInfo": { "when": 1000.0 } }),
            false,
        )
        .unwrap();
    registry
        .handle_api_call(
            &mv3_id,
            "alarms.create",
            json!({ "name": "repeat", "alarmInfo": { "when": 1000.0, "periodInMinutes": 2.0 } }),
            false,
        )
        .unwrap();
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "alarms.getAll", Value::Null, false)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let fired = registry.poll_due_alarms(1500.0);
    assert_eq!(fired.len(), 2);
    // one-shot removed, repeat rescheduled to 1500 + 120_000
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "alarms.get", json!({"name": "one-shot"}), false)
            .unwrap(),
        Value::Null
    );
    let repeat_alarm = registry
        .handle_api_call(&mv3_id, "alarms.get", json!({"name": "repeat"}), false)
        .unwrap();
    assert_eq!(repeat_alarm["scheduledTime"].as_f64().unwrap(), 121_500.0);

    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "alarms.clear", json!({"name": "repeat"}), false)
            .unwrap(),
        json!(true)
    );
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "alarms.clearAll", Value::Null, false)
            .unwrap(),
        json!(false)
    );

    // --- tabs.* ---
    // Non-incognito extension must NOT see incognito tab #2!
    let queried = registry
        .handle_api_call(&mv3_id, "tabs.query", json!({ "active": true }), false)
        .unwrap();
    assert_eq!(queried.as_array().unwrap().len(), 1);
    assert_eq!(queried[0]["id"], 1);

    assert!(matches!(
        registry.handle_api_call(&mv3_id, "tabs.get", json!({ "tabId": 2 }), false),
        Err(ExtensionError::IncognitoNotAllowed(_))
    ));

    let created = registry
        .handle_api_call(
            &mv3_id,
            "tabs.create",
            json!({ "url": "https://astralis.dev/", "pinned": true }),
            false,
        )
        .unwrap();
    let new_tab_id = created["id"].as_u64().unwrap();
    assert_eq!(created["pinned"], true);

    let updated = registry
        .handle_api_call(
            &mv3_id,
            "tabs.update",
            json!({ "tabId": new_tab_id, "updateProperties": { "url": "https://astralis.dev/docs" } }),
            false,
        )
        .unwrap();
    assert_eq!(updated["url"], "https://astralis.dev/docs");

    registry
        .handle_api_call(&mv3_id, "tabs.remove", json!({ "tabIds": [new_tab_id] }), false)
        .unwrap();
    assert!(
        registry
            .handle_api_call(&mv3_id, "tabs.get", json!({ "tabId": new_tab_id }), false)
            .is_err()
    );
}

#[test]
fn callback_storage_backend_supports_custom_encrypted_persistence() {
    type VaultMap = BTreeMap<(String, StorageArea), BTreeMap<String, Value>>;
    let vault: Arc<Mutex<VaultMap>> = Arc::new(Mutex::new(BTreeMap::new()));

    let v_load = Arc::clone(&vault);
    let v_save = Arc::clone(&vault);
    let v_del = Arc::clone(&vault);

    let backend = CallbackStorageBackend::new(
        move |ext_id, area| {
            Ok(v_load
                .lock()
                .get(&(ext_id.to_string(), area))
                .cloned()
                .unwrap_or_default())
        },
        move |ext_id, area, data| {
            v_save
                .lock()
                .insert((ext_id.to_string(), area), data.clone());
            Ok(())
        },
        move |ext_id| {
            v_del.lock().retain(|(id, _), _| id != ext_id);
            Ok(())
        },
    );

    let registry = ExtensionRegistry::new().with_storage_backend(Arc::new(backend));
    let id = registry
        .install_unpacked(&fixture_dir("sample-mv3"))
        .unwrap();

    registry
        .handle_api_call(&id, "storage.local.set", json!({ "secret": "cipher" }), false)
        .unwrap();
    assert_eq!(
        vault.lock().get(&(id.clone(), StorageArea::Local)).unwrap()["secret"],
        json!("cipher")
    );

    registry.uninstall(&id).unwrap();
    assert!(vault.lock().is_empty());
}

#[test]
fn main_world_content_script_omits_privileged_api_shim() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(
        tmp.path().join("manifest.json"),
        json!({
            "manifest_version": 3,
            "name": "Main World Ext",
            "version": "1.0",
            "content_scripts": [{
                "matches": ["https://example.com/*"],
                "js": ["page.js"],
                "world": "MAIN",
                "run_at": "document_start"
            }]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(tmp.path().join("page.js"), "window.__mainInjected = true;").unwrap();

    let registry = ExtensionRegistry::new();
    let id = registry.install_unpacked(tmp.path()).unwrap();

    let injs = registry.injections_for_url(&Url::parse("https://example.com/").unwrap(), false);
    assert_eq!(injs.len(), 1);
    assert_eq!(injs[0].world, ExecutionWorld::Main);
    assert!(injs[0].js.contains("window.__mainInjected = true;"));
    assert!(!injs[0].js.contains("__astralisExtSend"));
    assert!(!injs[0].js.contains("declarativeNetRequest"));

    // Page shim for popup/background still has full APIs
    let page_shim = registry.generate_page_shim(&id).unwrap();
    assert!(page_shim.contains("globalThis.chrome = __api;"));
    assert!(page_shim.contains("globalThis.browser = __api;"));
}

#[test]
fn cross_extension_dnr_allow_cannot_bypass_another_extensions_block() {
    let tmp = TempDir::new().unwrap();

    // Blocker extension (priority 10 block)
    let blocker_dir = tmp.path().join("blocker");
    std::fs::create_dir_all(&blocker_dir).unwrap();
    std::fs::write(
        blocker_dir.join("manifest.json"),
        json!({
            "manifest_version": 3,
            "name": "Blocker",
            "version": "1.0",
            "permissions": ["declarativeNetRequest"],
            "declarative_net_request": {
                "rule_resources": [{ "id": "r", "enabled": true, "path": "r.json" }]
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        blocker_dir.join("r.json"),
        json!([{
            "id": 1,
            "priority": 10,
            "action": { "type": "block" },
            "condition": { "urlFilter": "||tracker.test" }
        }])
        .to_string(),
    )
    .unwrap();

    // Second extension trying to bypass with priority 9999 allow
    let bypass_dir = tmp.path().join("bypass");
    std::fs::create_dir_all(&bypass_dir).unwrap();
    std::fs::write(
        bypass_dir.join("manifest.json"),
        json!({
            "manifest_version": 3,
            "name": "Bypass Attempt",
            "version": "1.0",
            "permissions": ["declarativeNetRequest"],
            "declarative_net_request": {
                "rule_resources": [{ "id": "r", "enabled": true, "path": "r.json" }]
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        bypass_dir.join("r.json"),
        json!([{
            "id": 1,
            "priority": 9999,
            "action": { "type": "allow" },
            "condition": { "urlFilter": "||tracker.test" }
        }])
        .to_string(),
    )
    .unwrap();

    let registry = ExtensionRegistry::new();
    registry.install_unpacked(&blocker_dir).unwrap();
    registry.install_unpacked(&bypass_dir).unwrap();

    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://tracker.test/beacon.js").unwrap(),
                ResourceType::Script,
            ),
            false,
        ),
        NetworkRuleOutcome::Block
    );
}
