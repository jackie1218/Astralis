use std::io::Write;

use astralis_extensions::*;
use http::HeaderMap;
use serde_json::json;
use tempfile::TempDir;
use url::Url;
use zip::write::SimpleFileOptions;

fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

#[test]
fn dnr_block_allow_priority_and_url_filter_anchors() {
    let rules_json = json!([
        {
            "id": 1,
            "priority": 10,
            "action": { "type": "block" },
            "condition": {
                "urlFilter": "||tracker.example.com^",
                "resourceTypes": ["script", "image"]
            }
        },
        {
            "id": 2,
            "priority": 10,
            "action": { "type": "allow" },
            "condition": {
                "urlFilter": "||safe.tracker.example.com/ok.js",
                "resourceTypes": ["script"]
            }
        },
        {
            "id": 3,
            "priority": 5,
            "action": { "type": "block" },
            "condition": {
                "urlFilter": "|https://exact.example.org/secret|",
                "isUrlFilterCaseSensitive": true
            }
        }
    ])
    .to_string();

    let rules = DnrEngine::parse_rules_json(&rules_json).unwrap();
    let mut engine = DnrEngine::new();
    engine.add_static_ruleset("main", true, rules).unwrap();

    // Matches subdomain with || anchor + ^ separator
    let blocked = RequestContext::new(
        Url::parse("https://ads.tracker.example.com/pixel.js").unwrap(),
        ResourceType::Script,
    );
    assert_eq!(engine.evaluate_request(&blocked), NetworkRuleOutcome::Block);

    // Must NOT match non-subdomain suffix (nottracker.example.com)
    let non_match = RequestContext::new(
        Url::parse("https://nottracker.example.com/pixel.js").unwrap(),
        ResourceType::Script,
    );
    assert_eq!(engine.evaluate_request(&non_match), NetworkRuleOutcome::Allow);

    // Must NOT match wrong resource type
    let wrong_type = RequestContext::new(
        Url::parse("https://ads.tracker.example.com/page").unwrap(),
        ResourceType::MainFrame,
    );
    assert_eq!(engine.evaluate_request(&wrong_type), NetworkRuleOutcome::Allow);

    // Equal priority allow beats block
    let allowed = RequestContext::new(
        Url::parse("https://safe.tracker.example.com/ok.js").unwrap(),
        ResourceType::Script,
    );
    assert_eq!(engine.evaluate_request(&allowed), NetworkRuleOutcome::Allow);

    // Case-sensitive start & end anchored filter
    let exact_hit = RequestContext::new(
        Url::parse("https://exact.example.org/secret").unwrap(),
        ResourceType::Xmlhttprequest,
    );
    assert_eq!(engine.evaluate_request(&exact_hit), NetworkRuleOutcome::Block);

    let wrong_case = RequestContext::new(
        Url::parse("https://exact.example.org/SECRET").unwrap(),
        ResourceType::Xmlhttprequest,
    );
    assert_eq!(engine.evaluate_request(&wrong_case), NetworkRuleOutcome::Allow);

    let extra_suffix = RequestContext::new(
        Url::parse("https://exact.example.org/secret/more").unwrap(),
        ResourceType::Xmlhttprequest,
    );
    assert_eq!(engine.evaluate_request(&extra_suffix), NetworkRuleOutcome::Allow);
}

#[test]
fn dnr_redirect_url_regex_substitution_and_transform() {
    let rules_json = json!([
        {
            "id": 1,
            "priority": 10,
            "action": {
                "type": "redirect",
                "redirect": { "url": "https://mirror.example.com/static.js" }
            },
            "condition": { "urlFilter": "/old.js" }
        },
        {
            "id": 2,
            "priority": 10,
            "action": {
                "type": "redirect",
                "redirect": { "regexSubstitution": "https://cdn.example.net/v2/\\1" }
            },
            "condition": {
                "regexFilter": "^https://legacy\\.example\\.com/assets/(.*)$"
            }
        },
        {
            "id": 3,
            "priority": 10,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "scheme": "https",
                        "port": "",
                        "queryTransform": {
                            "removeParams": ["utm_source", "fbclid"],
                            "addOrReplaceParams": [
                                { "key": "ref", "value": "astralis" },
                                { "key": "only_existing", "value": "x", "replaceOnly": true }
                            ]
                        }
                    }
                }
            },
            "condition": {
                "requestDomains": ["clean.example.com"]
            }
        }
    ])
    .to_string();

    let mut engine = DnrEngine::new();
    engine
        .update_dynamic_rules(&[], DnrEngine::parse_rules_json(&rules_json).unwrap())
        .unwrap();

    // 1. Static URL redirect
    let r1 = engine.evaluate_request(&RequestContext::new(
        Url::parse("https://site.test/old.js").unwrap(),
        ResourceType::Script,
    ));
    assert_eq!(
        r1,
        NetworkRuleOutcome::Redirect(Url::parse("https://mirror.example.com/static.js").unwrap())
    );

    // 2. Regex substitution redirect
    let r2 = engine.evaluate_request(&RequestContext::new(
        Url::parse("https://legacy.example.com/assets/img/logo.png").unwrap(),
        ResourceType::Image,
    ));
    assert_eq!(
        r2,
        NetworkRuleOutcome::Redirect(Url::parse("https://cdn.example.net/v2/img/logo.png").unwrap())
    );

    // 3. Transform redirect (strip tracking params, upgrade scheme, drop port, add param)
    let r3 = engine.evaluate_request(&RequestContext::new(
        Url::parse("http://clean.example.com:8080/post?id=42&utm_source=ad&fbclid=xyz").unwrap(),
        ResourceType::MainFrame,
    ));
    assert_eq!(
        r3,
        NetworkRuleOutcome::Redirect(
            Url::parse("https://clean.example.com/post?id=42&ref=astralis").unwrap()
        )
    );
}

#[test]
fn dnr_upgrade_scheme_and_modify_headers_with_domains() {
    let rules_json = json!([
        {
            "id": 10,
            "priority": 5,
            "action": { "type": "upgradeScheme" },
            "condition": { "requestDomains": ["upgrade.test"] }
        },
        {
            "id": 20,
            "priority": 8,
            "action": {
                "type": "modifyHeaders",
                "requestHeaders": [
                    { "header": "X-Privacy", "operation": "set", "value": "1" },
                    { "header": "X-Tracker", "operation": "remove" }
                ],
                "responseHeaders": [
                    { "header": "X-Frame-Options", "operation": "set", "value": "DENY" },
                    { "header": "Set-Cookie", "operation": "append", "value": "a=1" }
                ]
            },
            "condition": {
                "initiatorDomains": ["app.example.com"],
                "excludedInitiatorDomains": ["untrusted.app.example.com"],
                "excludedResourceTypes": ["image"]
            }
        }
    ])
    .to_string();

    let mut engine = DnrEngine::new();
    engine
        .update_session_rules(&[], DnrEngine::parse_rules_json(&rules_json).unwrap())
        .unwrap();

    // HTTP upgrades to HTTPS
    assert_eq!(
        engine.evaluate_request(&RequestContext::new(
            Url::parse("http://sub.upgrade.test/hello").unwrap(),
            ResourceType::MainFrame,
        )),
        NetworkRuleOutcome::UpgradeScheme(Url::parse("https://sub.upgrade.test/hello").unwrap())
    );
    // Already HTTPS -> no-op Allow (no redirect loop!)
    assert_eq!(
        engine.evaluate_request(&RequestContext::new(
            Url::parse("https://sub.upgrade.test/hello").unwrap(),
            ResourceType::MainFrame,
        )),
        NetworkRuleOutcome::Allow
    );
    // WS upgrades to WSS
    assert_eq!(
        engine.evaluate_request(&RequestContext::new(
            Url::parse("ws://upgrade.test/socket").unwrap(),
            ResourceType::Websocket,
        )),
        NetworkRuleOutcome::UpgradeScheme(Url::parse("wss://upgrade.test/socket").unwrap())
    );

    // Header modification matches allowed initiator
    let ctx_ok = RequestContext::new(
        Url::parse("https://api.service.test/data").unwrap(),
        ResourceType::Xmlhttprequest,
    )
    .with_initiator(Url::parse("https://sub.app.example.com/page").unwrap());

    match engine.evaluate_request(&ctx_ok) {
        NetworkRuleOutcome::ModifyHeaders {
            request_headers,
            response_headers,
        } => {
            let mut req_map = HeaderMap::new();
            req_map.insert("x-tracker", "bad".parse().unwrap());
            apply_header_modifications(&mut req_map, &request_headers).unwrap();
            assert_eq!(req_map.get("x-privacy").unwrap(), "1");
            assert!(req_map.get("x-tracker").is_none());

            let mut resp_map = HeaderMap::new();
            apply_header_modifications(&mut resp_map, &response_headers).unwrap();
            assert_eq!(resp_map.get("x-frame-options").unwrap(), "DENY");
            assert_eq!(resp_map.get("set-cookie").unwrap(), "a=1");
        }
        other => panic!("expected ModifyHeaders, got {other:?}"),
    }

    // Excluded more-specific initiator subdomain is NOT modified
    let ctx_excluded = RequestContext::new(
        Url::parse("https://api.service.test/data").unwrap(),
        ResourceType::Xmlhttprequest,
    )
    .with_initiator(Url::parse("https://untrusted.app.example.com/page").unwrap());
    assert_eq!(engine.evaluate_request(&ctx_excluded), NetworkRuleOutcome::Allow);

    // Excluded resource type (image) is NOT modified
    let ctx_img = RequestContext::new(
        Url::parse("https://api.service.test/pic.png").unwrap(),
        ResourceType::Image,
    )
    .with_initiator(Url::parse("https://app.example.com/page").unwrap());
    assert_eq!(engine.evaluate_request(&ctx_img), NetworkRuleOutcome::Allow);

    // Clearing session rules removes them
    engine.clear_session_rules();
    assert_eq!(engine.evaluate_request(&ctx_ok), NetworkRuleOutcome::Allow);
}

#[test]
fn dnr_mv2_web_request_compatibility() {
    let mut engine = DnrEngine::new();
    engine
        .add_web_request_rules(vec![
            WebRequestRule {
                id: 1,
                priority: 10,
                urls: vec!["*://*.ads.example.com/*".into()],
                types: vec![ResourceType::Script],
                action: WebRequestBlockingResponse::Cancel,
            },
            WebRequestRule {
                id: 2,
                priority: 5,
                urls: vec!["https://old.example.com/*".into()],
                types: vec![],
                action: WebRequestBlockingResponse::Redirect {
                    redirect_url: "https://new.example.com/home".into(),
                },
            },
        ])
        .unwrap();

    assert_eq!(
        engine.evaluate_request(&RequestContext::new(
            Url::parse("https://cdn.ads.example.com/ad.js").unwrap(),
            ResourceType::Script,
        )),
        NetworkRuleOutcome::Block
    );
    assert_eq!(
        engine.evaluate_request(&RequestContext::new(
            Url::parse("https://old.example.com/anything").unwrap(),
            ResourceType::MainFrame,
        )),
        NetworkRuleOutcome::Redirect(Url::parse("https://new.example.com/home").unwrap())
    );
}

#[test]
fn deterministic_extension_id_matches_chromium_sha256_alphabet() {
    // SHA-256("") = e3b0c442 98fc1c14 9afbf4c8 996fb924 ...
    // Mapping hex nibbles 0..15 -> a..p:
    // e->o, 3->d, b->l, 0->a, c->m, 4->e, 4->e, 2->c,
    // 9->j, 8->i, f->p, c->m, 1->b, c->m, 1->b, 4->e,
    // 9->j, a->k, f->p, b->l, f->p, 4->e, c->m, 8->i,
    // 9->j, 9->j, 6->g, f->p, b->l, 9->j, 2->c, 4->e
    let id = derive_extension_id(b"");
    assert!(is_valid_extension_id(&id));
    assert_eq!(id.len(), 32);
    // Exact byte-by-byte verification of first 16 bytes of SHA-256(""):
    let expected = extension_id_from_16_bytes(&[
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    ]);
    assert_eq!(id, expected);
    assert_eq!(id, "odlameecjipmbmbejkplpemijjgpljce");
    assert!(!is_valid_extension_id("odlameecjipmbmbejkplpemijjgpljcq")); // 'q' out of range
    assert!(!is_valid_extension_id("short"));
}

#[test]
fn load_unpacked_zip_xpi_crx2_and_crx3_packages() {
    let manifest = br#"{
        "manifest_version": 3,
        "name": "Packaged Test",
        "version": "1.0.0",
        "permissions": ["storage"],
        "content_scripts": [
            { "matches": ["<all_urls>"], "js": ["content.js"] }
        ]
    }"#;
    let content_js = b"console.log('packaged');";

    let zip_bytes = make_zip_bytes(&[
        ("manifest.json", manifest),
        ("content.js", content_js),
    ]);

    // 1. Unpacked dir
    let tmp = TempDir::new().unwrap();
    let unpacked_dir = tmp.path().join("unpacked");
    std::fs::create_dir_all(&unpacked_dir).unwrap();
    std::fs::write(unpacked_dir.join("manifest.json"), manifest).unwrap();
    std::fs::write(unpacked_dir.join("content.js"), content_js).unwrap();

    let pkg_unpacked = load_from_path(&unpacked_dir).unwrap();
    assert!(is_valid_extension_id(&pkg_unpacked.id));
    assert_eq!(pkg_unpacked.manifest.name, "Packaged Test");

    // 2. .zip and .xpi
    let zip_path = tmp.path().join("ext.zip");
    std::fs::write(&zip_path, &zip_bytes).unwrap();
    let xpi_path = tmp.path().join("ext.xpi");
    std::fs::write(&xpi_path, &zip_bytes).unwrap();

    let pkg_zip = load_from_path(&zip_path).unwrap();
    let pkg_xpi = load_from_path(&xpi_path).unwrap();
    assert_eq!(pkg_zip.id, pkg_xpi.id);
    assert_eq!(pkg_zip.id, derive_extension_id(&zip_bytes));

    // 3. CRX2 with publisher public key
    let pubkey = b"mock-rsa-der-public-key-for-crx2-testing";
    let sig = b"mock-signature-bytes";
    let crx2_bytes = build_crx2(&zip_bytes, pubkey, sig);
    let crx2_path = tmp.path().join("ext_v2.crx");
    std::fs::write(&crx2_path, &crx2_bytes).unwrap();

    let header2 = parse_crx_header(&crx2_bytes).unwrap();
    assert_eq!(header2.version, 2);
    assert_eq!(header2.public_key.as_deref(), Some(pubkey.as_slice()));

    let pkg_crx2 = load_from_path(&crx2_path).unwrap();
    assert_eq!(pkg_crx2.id, derive_extension_id(pubkey));

    // 4. CRX3 with protobuf header + crx_id
    let pubkey3 = b"mock-ecdsa-der-public-key-for-crx3-testing";
    let crx3_bytes = build_crx3(&zip_bytes, Some(pubkey3));
    let crx3_path = tmp.path().join("ext_v3.crx");
    std::fs::write(&crx3_path, &crx3_bytes).unwrap();

    let header3 = parse_crx_header(&crx3_bytes).unwrap();
    assert_eq!(header3.version, 3);
    assert!(header3.crx_id.is_some());
    assert_eq!(header3.public_key.as_deref(), Some(pubkey3.as_slice()));

    let pkg_crx3 = load_from_path(&crx3_path).unwrap();
    assert_eq!(pkg_crx3.id, derive_extension_id(pubkey3));
}

#[test]
fn loader_rejects_zip_traversal_bad_crx_and_escaping_symlinks() {
    let manifest = br#"{ "manifest_version": 3, "name": "Evil", "version": "1.0" }"#;

    // 1. Zip path traversal
    let bad_zip = make_zip_bytes(&[
        ("manifest.json", manifest),
        ("../escape.txt", b"pwned"),
    ]);
    assert!(matches!(
        load_zip_bytes(&bad_zip, ExtensionSource::InMemory),
        Err(ExtensionError::PathTraversal(_))
    ));

    // 2. Invalid CRX magic and version
    assert!(matches!(
        parse_crx_header(b"BAD!000000000000"),
        Err(ExtensionError::InvalidPackage(_))
    ));
    let mut bad_ver = Vec::from(&b"Cr24"[..]);
    bad_ver.extend_from_slice(&99u32.to_le_bytes());
    bad_ver.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        parse_crx_header(&bad_ver),
        Err(ExtensionError::InvalidPackage(_))
    ));

    // 3. Escaping symlink inside unpacked directory (Unix)
    #[cfg(unix)]
    {
        let tmp = TempDir::new().unwrap();
        let outside_file = tmp.path().join("secret.txt");
        std::fs::write(&outside_file, b"secret").unwrap();

        let ext_dir = tmp.path().join("ext");
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::write(ext_dir.join("manifest.json"), manifest).unwrap();
        std::os::unix::fs::symlink(&outside_file, ext_dir.join("leak.txt")).unwrap();

        assert!(matches!(
            load_unpacked_dir(&ext_dir),
            Err(ExtensionError::PathTraversal(_))
        ));
    }
}
