use std::path::PathBuf;

use astralis_extensions::*;
use serde_json::{Value, json};
use tempfile::TempDir;
use url::Url;

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/extensions")
        .join(name)
}

#[test]
fn dnr_domain_type_methods_extension_path_and_validation() {
    let mut engine = DnrEngine::new();
    let rules = DnrEngine::parse_rules_json(
        &json!([
            {
                "id": 1,
                "priority": 10,
                "action": { "type": "block" },
                "condition": {
                    "domainType": "thirdParty",
                    "requestMethods": ["POST"]
                }
            },
            {
                "id": 2,
                "priority": 10,
                "action": {
                    "type": "redirect",
                    "redirect": { "extensionPath": "/web_accessible.txt" }
                },
                "condition": {
                    "urlFilter": "/ext-redirect",
                    "excludedRequestMethods": ["DELETE"]
                }
            }
        ])
        .to_string(),
    )
    .unwrap();
    engine.add_static_ruleset("rs1", true, rules).unwrap();

    // First-party POST is allowed
    let fp_post = RequestContext::new(
        Url::parse("https://api.example.com/submit").unwrap(),
        ResourceType::Xmlhttprequest,
    )
    .with_initiator(Url::parse("https://www.example.com/form").unwrap())
    .with_method("POST");
    assert_eq!(engine.evaluate_request(&fp_post), NetworkRuleOutcome::Allow);

    // Third-party POST is blocked
    let tp_post = RequestContext::new(
        Url::parse("https://tracker.other.org/submit").unwrap(),
        ResourceType::Xmlhttprequest,
    )
    .with_initiator(Url::parse("https://www.example.com/form").unwrap())
    .with_method("POST");
    assert_eq!(engine.evaluate_request(&tp_post), NetworkRuleOutcome::Block);

    // Third-party GET is allowed (method mismatch)
    let tp_get = tp_post.clone().with_method("GET");
    assert_eq!(engine.evaluate_request(&tp_get), NetworkRuleOutcome::Allow);

    // Validation failures
    let bad_rules = [
        json!([{ "id": 0, "action": { "type": "block" }, "condition": {} }]),
        json!([{ "id": 1, "priority": 0, "action": { "type": "block" }, "condition": {} }]),
        json!([{ "id": 1, "action": { "type": "block" }, "condition": { "urlFilter": "a", "regexFilter": "b" } }]),
        json!([{ "id": 1, "action": { "type": "redirect" }, "condition": {} }]),
        json!([{ "id": 1, "action": { "type": "redirect", "redirect": { "regexSubstitution": "https://a/\\1" } }, "condition": { "urlFilter": "a" } }]),
        json!([{ "id": 1, "action": { "type": "modifyHeaders" }, "condition": {} }]),
        json!([{ "id": 1, "action": { "type": "modifyHeaders", "requestHeaders": [{ "header": "X-A", "operation": "set" }] }, "condition": {} }]),
    ];
    for (idx, bad) in bad_rules.into_iter().enumerate() {
        assert!(
            DnrEngine::parse_rules_json(&bad.to_string()).is_err(),
            "bad DNR rule #{idx} should fail validation"
        );
    }

    // Atomic dynamic rule update rejects duplicate ID without mutating existing state
    let r1 = DnrEngine::parse_rules_json(
        &json!([{ "id": 10, "action": { "type": "block" }, "condition": { "urlFilter": "/a" } }]).to_string(),
    )
    .unwrap();
    engine.update_dynamic_rules(&[], r1).unwrap();
    assert_eq!(engine.get_dynamic_rules(None).len(), 1);

    // Trying to add id 10 again without listing 10 in remove_rule_ids fails atomically
    let dup = DnrEngine::parse_rules_json(
        &json!([
            { "id": 11, "action": { "type": "block" }, "condition": { "urlFilter": "/b" } },
            { "id": 10, "action": { "type": "block" }, "condition": { "urlFilter": "/c" } }
        ])
        .to_string(),
    )
    .unwrap();
    assert!(engine.update_dynamic_rules(&[], dup).is_err());
    assert_eq!(engine.get_dynamic_rules(None).len(), 1);
    assert_eq!(engine.get_dynamic_rules(Some(&[10])).len(), 1);
    assert!(engine.get_dynamic_rules(Some(&[11])).is_empty());
}

#[test]
fn dnr_redirect_extension_path_and_static_ruleset_toggling() {
    let registry = ExtensionRegistry::new();
    let mv3_id = registry
        .install_unpacked(&fixture_dir("sample-mv3"))
        .unwrap();

    // Add a dynamic rule using extensionPath redirect
    registry
        .handle_api_call(
            &mv3_id,
            "declarativeNetRequest.updateDynamicRules",
            json!({
                "addRules": [{
                    "id": 50,
                    "priority": 10,
                    "action": {
                        "type": "redirect",
                        "redirect": { "extensionPath": "/web_accessible.txt" }
                    },
                    "condition": { "urlFilter": "/go-to-ext-asset" }
                }]
            }),
            false,
        )
        .unwrap();

    let expected_url = Url::parse(&format!("chrome-extension://{mv3_id}/web_accessible.txt")).unwrap();
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/go-to-ext-asset").unwrap(),
                ResourceType::Xmlhttprequest,
            ),
            false,
        ),
        NetworkRuleOutcome::Redirect(expected_url)
    );

    // Toggle static ruleset off & verify static block rule stops matching
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "declarativeNetRequest.getEnabledRulesets", Value::Null, false)
            .unwrap(),
        json!(["default_rules"])
    );
    registry
        .handle_api_call(
            &mv3_id,
            "declarativeNetRequest.updateEnabledRulesets",
            json!({ "disableRulesetIds": ["default_rules"] }),
            false,
        )
        .unwrap();
    assert_eq!(
        registry
            .handle_api_call(&mv3_id, "declarativeNetRequest.getEnabledRulesets", Value::Null, false)
            .unwrap(),
        json!([])
    );
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/blocked-by-mv3").unwrap(),
                ResourceType::Xmlhttprequest,
            ),
            false,
        ),
        NetworkRuleOutcome::Allow
    );

    // Re-enable static ruleset
    registry
        .handle_api_call(
            &mv3_id,
            "declarativeNetRequest.updateEnabledRulesets",
            json!({ "enableRulesetIds": ["default_rules"] }),
            false,
        )
        .unwrap();
    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://example.com/blocked-by-mv3").unwrap(),
                ResourceType::Xmlhttprequest,
            ),
            false,
        ),
        NetworkRuleOutcome::Block
    );
}

#[test]
fn mv2_web_request_registration_and_mv3_rejection() {
    let registry = ExtensionRegistry::new();
    let mv2_id = registry
        .install_unpacked(&fixture_dir("sample-mv2"))
        .unwrap();
    let mv3_id = registry
        .install_unpacked(&fixture_dir("sample-mv3"))
        .unwrap();

    // MV2 extension with webRequest + webRequestBlocking succeeds
    registry
        .register_web_request_rules(
            &mv2_id,
            vec![WebRequestRule {
                id: 1,
                priority: 10,
                urls: vec!["*://*.mv2-blocked.test/*".into()],
                types: vec![ResourceType::Script],
                action: WebRequestBlockingResponse::Cancel,
            }],
        )
        .unwrap();

    assert_eq!(
        registry.evaluate_network_request(
            &RequestContext::new(
                Url::parse("https://ads.mv2-blocked.test/track.js").unwrap(),
                ResourceType::Script,
            ),
            false,
        ),
        NetworkRuleOutcome::Block
    );

    // MV3 extension cannot register blocking webRequest rules
    assert!(
        registry
            .register_web_request_rules(
                &mv3_id,
                vec![WebRequestRule {
                    id: 1,
                    priority: 10,
                    urls: vec!["<all_urls>".into()],
                    types: vec![],
                    action: WebRequestBlockingResponse::Cancel,
                }],
            )
            .is_err()
    );
}

#[test]
fn manifest_key_pins_extension_id_and_mv3_war_extension_ids_work() {
    // Base64("astralis-pinned-key") = "YXN0cmFsaXMtcGlubmVkLWtleQ=="
    let pinned_id = derive_extension_id(b"astralis-pinned-key");

    let tmp = TempDir::new().unwrap();
    let provider_dir = tmp.path().join("provider");
    std::fs::create_dir_all(&provider_dir).unwrap();
    std::fs::write(
        provider_dir.join("manifest.json"),
        json!({
            "manifest_version": 3,
            "name": "Pinned Provider",
            "version": "1.0",
            "key": "YXN0cmFsaXMtcGlubmVkLWtleQ==",
            "web_accessible_resources": [
                {
                    "resources": ["shared/*.json"],
                    "extension_ids": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::create_dir_all(provider_dir.join("shared")).unwrap();
    std::fs::write(provider_dir.join("shared/data.json"), br#"{"ok":true}"#).unwrap();

    let registry = ExtensionRegistry::new();
    let installed_id = registry.install_unpacked(&provider_dir).unwrap();
    assert_eq!(installed_id, pinned_id);

    // Allowed peer extension can load shared/data.json
    let allowed_ext =
        Url::parse("chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/bg.html").unwrap();
    let res = registry
        .resolve_extension_resource(
            "chrome-extension",
            &installed_id,
            "shared/data.json",
            Some(&allowed_ext),
        )
        .unwrap();
    assert_eq!(res.mime_type, "application/json; charset=utf-8");

    // Different peer extension is denied
    let denied_ext =
        Url::parse("chrome-extension://cccccccccccccccccccccccccccccccc/bg.html").unwrap();
    assert!(matches!(
        registry.resolve_extension_resource(
            "chrome-extension",
            &installed_id,
            "shared/data.json",
            Some(&denied_ext),
        ),
        Err(ExtensionError::AccessDenied(_))
    ));
}

#[test]
fn multi_extension_modify_headers_merge_in_priority_order() {
    let tmp = TempDir::new().unwrap();

    let make_hdr_ext = |name: &str, prio: u32, hdr: &str, val: &str| {
        let dir = tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            json!({
                "manifest_version": 3,
                "name": name,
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
            dir.join("r.json"),
            json!([{
                "id": 1,
                "priority": prio,
                "action": {
                    "type": "modifyHeaders",
                    "requestHeaders": [{ "header": hdr, "operation": "set", "value": val }]
                },
                "condition": { "urlFilter": "||merge.test" }
            }])
            .to_string(),
        )
        .unwrap();
        dir
    };

    let d1 = make_hdr_ext("ext-low", 2, "X-Low", "2");
    let d2 = make_hdr_ext("ext-high", 20, "X-High", "20");

    let registry = ExtensionRegistry::new();
    registry.install_unpacked(&d1).unwrap();
    registry.install_unpacked(&d2).unwrap();

    match registry.evaluate_network_request(
        &RequestContext::new(
            Url::parse("https://merge.test/api").unwrap(),
            ResourceType::Xmlhttprequest,
        ),
        false,
    ) {
        NetworkRuleOutcome::ModifyHeaders {
            request_headers, ..
        } => {
            assert_eq!(request_headers.len(), 2);
            // Higher priority rule comes first
            assert_eq!(request_headers[0].header, "X-High");
            assert_eq!(request_headers[1].header, "X-Low");
        }
        other => panic!("expected ModifyHeaders, got {other:?}"),
    }
}

#[test]
fn shim_escapes_script_breakout_and_exposes_mv2_and_mv3_apis() {
    let manifest = ExtensionManifest::from_json(json!({
        "manifest_version": 3,
        "name": "Safe </script> & Test",
        "version": "1.0.0"
    }))
    .unwrap();
    let ext_id = derive_extension_id(b"shim-test");
    let page_shim = generate_extension_page_shim(&ext_id, &manifest, DEFAULT_EXTENSION_SCHEME);

    // Must never contain raw `</script>`
    assert!(!page_shim.contains("</script>"));
    assert!(page_shim.contains("\\u003c/script\\u003e"));
    // Exposes both chrome and browser, plus all required API namespaces
    for expected in [
        "globalThis.chrome = __api;",
        "globalThis.browser = __api;",
        "__astralisExtSend",
        "getManifest()",
        "getURL(",
        "sendMessage(",
        "browserAction:",
        "declarativeNetRequest:",
        "updateDynamicRules(",
        "updateSessionRules(",
        "permissions:",
        "alarms:",
        "tabs:",
    ] {
        assert!(
            page_shim.contains(expected),
            "generated shim missing '{expected}'"
        );
    }
}

