use astralis_extensions::*;
use serde_json::json;
use url::Url;

#[test]
fn parse_full_mv2_manifest_and_split_host_permissions() {
    let raw = json!({
        "manifest_version": 2,
        "name": "Full MV2 Ext",
        "version": "1.4.2.9",
        "version_name": "1.4.2 beta",
        "description": "Comprehensive MV2 test",
        "default_locale": "en_US",
        "icons": {
            "16": "icons/16.png",
            "48": "icons/48.png",
            "128": "icons/128.png"
        },
        "permissions": [
            "storage",
            "tabs",
            "https://*.example.com/*",
            "<all_urls>",
            "storage",
            "webRequest",
            "webRequestBlocking"
        ],
        "optional_permissions": [
            "alarms",
            "https://optional.example.org/*"
        ],
        "background": {
            "scripts": ["bg1.js", "bg2.js"],
            "persistent": false
        },
        "browser_action": {
            "default_icon": "icons/action.png",
            "default_title": "Click MV2",
            "default_popup": "popup.html"
        },
        "content_scripts": [
            {
                "matches": ["*://*.example.com/*"],
                "exclude_matches": ["https://admin.example.com/*"],
                "include_globs": ["*example.com/articles/*"],
                "exclude_globs": ["*secret*"],
                "js": ["content.js"],
                "css": ["style.css"],
                "run_at": "document_start",
                "all_frames": true
            }
        ],
        "web_accessible_resources": ["assets/*", "popup.html"],
        "content_security_policy": "script-src 'self'; object-src 'self'",
        "options_page": "options.html",
        "options_ui": {
            "page": "options_ui.html",
            "open_in_tab": true,
            "browser_style": true
        },
        "incognito": "spanning",
        "commands": {
            "toggle-feature": {
                "suggested_key": "Ctrl+Shift+Y",
                "description": "Toggle feature",
                "global": true
            }
        }
    });

    let m = ExtensionManifest::from_json(raw).expect("valid MV2 manifest");
    assert_eq!(m.manifest_version, ManifestVersion::V2);
    assert_eq!(m.name, "Full MV2 Ext");
    assert_eq!(m.version, "1.4.2.9");
    assert_eq!(m.default_locale.as_deref(), Some("en_US"));

    // Host patterns were split cleanly from API permissions and deduplicated.
    assert_eq!(
        m.permissions,
        vec!["storage", "tabs", "webRequest", "webRequestBlocking"]
    );
    assert_eq!(
        m.host_permissions,
        vec!["https://*.example.com/*", "<all_urls>"]
    );
    assert_eq!(m.optional_permissions, vec!["alarms"]);
    assert_eq!(
        m.optional_host_permissions,
        vec!["https://optional.example.org/*"]
    );

    assert_eq!(
        m.background,
        Some(BackgroundSpec::Mv2 {
            scripts: vec!["bg1.js".into(), "bg2.js".into()],
            page: None,
            persistent: false,
        })
    );

    let action = m.action.as_ref().expect("normalized browser_action");
    assert_eq!(action.kind, ActionKind::BrowserAction);
    assert_eq!(action.default_icon.get("default").map(String::as_str), Some("icons/action.png"));
    assert_eq!(action.default_title.as_deref(), Some("Click MV2"));
    assert_eq!(action.default_popup.as_deref(), Some("popup.html"));

    assert_eq!(m.content_scripts.len(), 1);
    assert_eq!(m.content_scripts[0].run_at, RunAt::DocumentStart);
    assert!(m.content_scripts[0].all_frames);
    assert_eq!(m.content_scripts[0].world, ExecutionWorld::Isolated);

    assert_eq!(
        m.web_accessible_resources,
        WebAccessibleResources::Mv2(vec!["assets/*".into(), "popup.html".into()])
    );
    assert_eq!(m.options_page_path(), Some("options_ui.html"));
    assert_eq!(m.incognito, IncognitoMode::Spanning);
    assert!(m.commands["toggle-feature"].global);
}

#[test]
fn parse_mv2_page_action_and_background_page() {
    let raw = json!({
        "manifest_version": 2,
        "name": "Page Action MV2",
        "version": "1.0",
        "background": {
            "page": "background.html"
        },
        "page_action": {
            "default_icon": { "16": "i16.png", "32": "i32.png" },
            "default_title": "Page Action"
        }
    });

    let m = ExtensionManifest::from_json(raw).expect("valid MV2 page_action manifest");
    assert_eq!(
        m.background,
        Some(BackgroundSpec::Mv2 {
            scripts: vec![],
            page: Some("background.html".into()),
            persistent: true, // MV2 default
        })
    );
    let action = m.action.expect("normalized page_action");
    assert_eq!(action.kind, ActionKind::PageAction);
    assert_eq!(action.default_icon.len(), 2);
    assert_eq!(m.content_security_policy.extension_pages, DEFAULT_MV2_CSP);
}

#[test]
fn parse_full_mv3_manifest() {
    let raw = json!({
        "manifest_version": 3,
        "name": "Full MV3 Ext",
        "version": "3.1.0",
        "permissions": ["storage", "declarativeNetRequest", "alarms"],
        "optional_permissions": ["tabs"],
        "host_permissions": ["https://*.example.com/*"],
        "optional_host_permissions": ["https://optional.example.com/*"],
        "background": {
            "service_worker": "sw.js",
            "type": "module"
        },
        "action": {
            "default_title": "MV3 Action",
            "default_popup": "popup.html"
        },
        "content_scripts": [
            {
                "matches": ["https://example.com/*"],
                "js": ["main_world.js"],
                "run_at": "document_end",
                "world": "MAIN"
            }
        ],
        "declarative_net_request": {
            "rule_resources": [
                { "id": "ruleset_1", "enabled": true, "path": "rules/block.json" }
            ]
        },
        "web_accessible_resources": [
            {
                "resources": ["injected.css", "assets/*.png"],
                "matches": ["https://*.example.com/*"],
                "extension_ids": ["*"]
            }
        ],
        "content_security_policy": {
            "extension_pages": "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'",
            "sandbox": "sandbox allow-scripts; script-src 'self' 'unsafe-eval'"
        },
        "incognito": "not_allowed"
    });

    let m = ExtensionManifest::from_json(raw).expect("valid MV3 manifest");
    assert_eq!(m.manifest_version, ManifestVersion::V3);
    assert_eq!(
        m.background,
        Some(BackgroundSpec::ServiceWorker {
            service_worker: "sw.js".into(),
            module_type: ServiceWorkerType::Module,
        })
    );
    assert_eq!(m.action.as_ref().unwrap().kind, ActionKind::Action);
    assert_eq!(m.content_scripts[0].world, ExecutionWorld::Main);
    assert_eq!(m.incognito, IncognitoMode::NotAllowed);
    assert!(m.content_security_policy.sandbox.is_some());
    assert_eq!(
        m.declarative_net_request.as_ref().unwrap().rule_resources[0].id,
        "ruleset_1"
    );
}

#[test]
fn reject_invalid_manifest_versions_and_missing_required_fields() {
    assert!(matches!(
        ExtensionManifest::from_json(json!({ "manifest_version": 1, "name": "Old", "version": "1.0" })),
        Err(ExtensionError::UnsupportedManifestVersion(1))
    ));
    assert!(matches!(
        ExtensionManifest::from_json(json!({ "manifest_version": 4, "name": "Future", "version": "1.0" })),
        Err(ExtensionError::UnsupportedManifestVersion(4))
    ));
    assert!(matches!(
        ExtensionManifest::from_json(json!({ "name": "NoMV", "version": "1.0" })),
        Err(ExtensionError::InvalidManifest(_))
    ));
    assert!(matches!(
        ExtensionManifest::from_json(json!({ "manifest_version": 3, "name": "   ", "version": "1.0" })),
        Err(ExtensionError::InvalidManifest(_))
    ));
    assert!(matches!(
        ExtensionManifest::from_json(json!({ "manifest_version": 3, "name": "BadVer", "version": "1.2.3.4.5" })),
        Err(ExtensionError::InvalidManifest(_))
    ));
    assert!(matches!(
        ExtensionManifest::from_json(json!({ "manifest_version": 3, "name": "BadVer", "version": "1.alpha" })),
        Err(ExtensionError::InvalidManifest(_))
    ));
}

#[test]
fn reject_mv2_and_mv3_cross_version_misconfigurations() {
    // MV3 using MV2-only fields
    let bad_mv3_cases = vec![
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "browser_action": {} }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "page_action": {} }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "background": { "scripts": ["bg.js"] } }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "background": { "page": "bg.html" } }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "content_security_policy": "script-src 'self'" }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "web_accessible_resources": ["a.png"] }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "permissions": ["https://example.com/*"] }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "permissions": ["webRequestBlocking"] }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "content_security_policy": { "extension_pages": "script-src 'self' 'unsafe-eval'" } }),
        json!({ "manifest_version": 3, "name": "A", "version": "1.0", "content_security_policy": { "extension_pages": "script-src 'self' https://evil.example/a.js" } }),
    ];

    for (idx, case) in bad_mv3_cases.into_iter().enumerate() {
        assert!(
            ExtensionManifest::from_json(case).is_err(),
            "MV3 bad case #{idx} should fail validation"
        );
    }

    // MV2 using MV3-only fields or conflicting MV2 fields
    let bad_mv2_cases = vec![
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "action": {} }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "host_permissions": ["<all_urls>"] }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "background": { "service_worker": "sw.js" } }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "background": { "scripts": ["a.js"], "page": "b.html" } }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "browser_action": {}, "page_action": {} }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "content_security_policy": { "extension_pages": "script-src 'self'" } }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "web_accessible_resources": [{ "resources": ["a.txt"], "matches": ["<all_urls>"] }] }),
        json!({ "manifest_version": 2, "name": "B", "version": "1.0", "icons": { "48": "../outside.png" } }),
    ];

    for (idx, case) in bad_mv2_cases.into_iter().enumerate() {
        assert!(
            ExtensionManifest::from_json(case).is_err(),
            "MV2 bad case #{idx} should fail validation"
        );
    }
}

#[test]
fn match_patterns_cover_all_urls_wildcards_subdomains_and_paths() {
    let all = MatchPattern::parse("<all_urls>").unwrap();
    assert!(all.matches(&Url::parse("https://example.com/a").unwrap()));
    assert!(all.matches(&Url::parse("http://localhost:8080/test").unwrap()));
    assert!(all.matches(&Url::parse("file:///tmp/index.html").unwrap()));
    assert!(all.matches(&Url::parse("wss://stream.example.com/ws").unwrap()));
    assert!(!all.matches(&Url::parse("about:blank").unwrap()));
    assert!(!all.matches(&Url::parse("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/p.html").unwrap()));

    let wildcard_sub = MatchPattern::parse("*://*.example.com/*").unwrap();
    assert!(wildcard_sub.matches(&Url::parse("http://example.com/").unwrap()));
    assert!(wildcard_sub.matches(&Url::parse("https://sub.example.com/foo/bar?x=1").unwrap()));
    assert!(wildcard_sub.matches(&Url::parse("https://a.b.example.com:8443/path").unwrap()));
    assert!(!wildcard_sub.matches(&Url::parse("https://notexample.com/").unwrap()));
    assert!(!wildcard_sub.matches(&Url::parse("ftp://example.com/file").unwrap()));

    let exact_query = MatchPattern::parse("https://example.com/search?q=*").unwrap();
    assert!(exact_query.matches(&Url::parse("https://example.com/search?q=rust").unwrap()));
    assert!(!exact_query.matches(&Url::parse("https://example.com/searchXq=rust").unwrap()));

    let file_pat = MatchPattern::parse("file:///home/user/*.html").unwrap();
    assert!(file_pat.matches(&Url::parse("file:///home/user/test.html").unwrap()));
    assert!(!file_pat.matches(&Url::parse("file:///home/user/test.txt").unwrap()));

    // Subsumption
    let broad = MatchPattern::parse("*://*.example.com/*").unwrap();
    let narrow = MatchPattern::parse("https://api.example.com/v1/*").unwrap();
    assert!(broad.subsumes(&narrow));
    assert!(!narrow.subsumes(&broad));
    assert!(all.subsumes(&narrow));
}

#[test]
fn match_pattern_rejects_malformed_inputs() {
    let invalid = [
        "",
        "https://example.com",
        "javascript://example.com/*",
        "https://foo.*.com/*",
        "https://*example.com/*",
        "https://example.com:8080/*",
        "http:///no-host",
        "data:text/html,hi",
    ];
    for pat in invalid {
        assert!(
            MatchPattern::parse(pat).is_err(),
            "pattern '{pat}' should be rejected"
        );
    }
}

#[test]
fn chrome_globs_and_content_script_matching() {
    assert!(glob_match("*example.com/p?ge/*", "https://example.com/page/123"));
    assert!(glob_match("*example.com/p?ge/*", "https://example.com/poge/abc"));
    assert!(!glob_match("*example.com/p?ge/*", "https://example.com/pge/123"));

    let spec = ContentScriptSpec {
        matches: vec!["*://*.example.com/*".into()],
        exclude_matches: vec!["https://blocked.example.com/*".into()],
        include_globs: vec!["*example.com/app/v?/*".into()],
        exclude_globs: vec!["*debug=true*".into()],
        js: vec!["content.js".into()],
        css: vec![],
        run_at: RunAt::DocumentIdle,
        all_frames: false,
        match_about_blank: false,
        world: ExecutionWorld::Isolated,
    };

    assert!(matches_content_script(
        &spec,
        &Url::parse("https://www.example.com/app/v2/home").unwrap()
    ));
    assert!(!matches_content_script(
        &spec,
        &Url::parse("https://blocked.example.com/app/v2/home").unwrap()
    ));
    assert!(!matches_content_script(
        &spec,
        &Url::parse("https://www.example.com/app/v2/home?debug=true").unwrap()
    ));
    assert!(!matches_content_script(
        &spec,
        &Url::parse("https://www.example.com/other/page").unwrap()
    ));
}
