//! Web-Spec Conformance Suite 7: End-to-End Astralis Browser Engine Integration.
//!
//! Exercises Astralis's real browser engine stack against live headless Servo WebViews:
//! 1. Incognito / Private Browsing Isolation + `SiteDataManager::clear_private_data()`
//! 2. Manifest v2 & v3 Extensions (`ExtensionRegistry` + `UserContentManager` +
//!    `chrome-extension://` `ProtocolHandler` + MV3 `declarativeNetRequest` interception)
//! 3. HTTPS-First Policy & Content Blocker (`HttpsFirstPolicy` + `ContentBlocker`)
//! 4. Passkeys (ES256 & Ed25519), `.avault` Vault & Encrypted Cookie/Cache Storage
//!    (with zero plaintext leakage on disk) + Theme CSS variable injection.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;

use astralis_extensions::{
    ExtensionRegistry, NetworkRuleOutcome, RequestContext, ResourceType, is_valid_extension_id,
};
use astralis_security::{
    BlockDecision, ContentBlocker, HttpsFirstPolicy, HttpsMode, NavigationDecision,
};
use astralis_storage::{
    CacheEntryMeta, EncryptedCacheStore, EncryptedCookieStore, MasterKey,
};
use astralis_theme::ThemeManager;
use astralis_vault::{
    AssertPasskeyRequest, CreatePasskeyRequest, KdfParams, PasskeyAlgorithm, PasswordEntry, Vault,
    get_assertion, verify_assertion,
};
use astralis_web_tests::{
    SpecHarness, SpecSuiteRunner, TestWebViewDelegate, WebViewOptions,
};
use http::{HeaderValue, StatusCode};
use servo::protocol_handler::{
    DoneChannel, FetchContext, HttpStatus, ProtocolHandler, ProtocolRegistry, Request,
    ResourceFetchTiming, Response, ResponseBody,
};
use servo::user_contents::UserStyleSheet;
use servo::{UserContentManager, UserScript, WebResourceResponse};
use tempfile::tempdir;
use url::Url;

fn extension_fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/extensions")
        .join(name)
}

/// Servo custom [`ProtocolHandler`] serving `chrome-extension://<id>/<path>` via [`ExtensionRegistry`].
struct ChromeExtensionProtocolHandler {
    registry: Arc<ExtensionRegistry>,
}

impl ProtocolHandler for ChromeExtensionProtocolHandler {
    fn load(
        &self,
        request: &mut Request,
        _done_chan: &mut DoneChannel,
        _context: &FetchContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send>> {
        let servo_url = request.current_url();
        let ext_id = servo_url.host_str().unwrap_or("").to_string();
        let path = servo_url.path().to_string();

        // Extract requester origin from Origin or Referer header when present.
        let requester_origin = request
            .headers
            .get(http::header::ORIGIN)
            .or_else(|| request.headers.get(http::header::REFERER))
            .and_then(|v| v.to_str().ok())
            .and_then(|s| Url::parse(s).ok());

        let mut response = Response::new(servo_url, ResourceFetchTiming::new(request.timing_type()));
        match self.registry.resolve_extension_resource(
            "chrome-extension",
            &ext_id,
            &path,
            requester_origin.as_ref(),
        ) {
            Ok(resource) => {
                *response.body.lock() = ResponseBody::Done(resource.bytes);
                if let Ok(ct) = HeaderValue::from_str(&resource.mime_type) {
                    response.headers.insert(http::header::CONTENT_TYPE, ct);
                }
                if let Ok(csp) = HeaderValue::from_str(&resource.csp) {
                    response
                        .headers
                        .insert(http::header::CONTENT_SECURITY_POLICY, csp);
                }
                response.headers.insert(
                    http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("*"),
                );
                response.status = HttpStatus::default();
            },
            Err(err) => {
                let code = match err {
                    astralis_extensions::ExtensionError::AccessDenied(_) => StatusCode::FORBIDDEN,
                    _ => StatusCode::NOT_FOUND,
                };
                *response.body.lock() = ResponseBody::Done(err.to_string().into_bytes());
                response.headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                response.status = HttpStatus::new(code, code.canonical_reason().unwrap_or("Error").as_bytes().to_vec());
            },
        }

        Box::pin(std::future::ready(response))
    }

    fn is_fetchable(&self) -> bool {
        true
    }

    fn is_secure(&self) -> bool {
        true
    }
}

#[test]
fn spec_astralis_features_suite() {
    let ext_registry = Arc::new(ExtensionRegistry::new());
    let mut protocol_registry = ProtocolRegistry::default();
    let _ = protocol_registry.register(
        "chrome-extension",
        ChromeExtensionProtocolHandler {
            registry: ext_registry.clone(),
        },
    );

    let harness = SpecHarness::new_with_protocol_registry(protocol_registry);
    let mut suite = SpecSuiteRunner::new("spec_astralis_features");

    // -------------------------------------------------------------------------
    // 1. Incognito / Private Browsing Isolation & clear_private_data()
    // -------------------------------------------------------------------------
    suite.run("incognito_isolation_and_clear_private_data", || {
        let origin_url = harness.server().register_html(
            "/astralis/incognito-test",
            "<!DOCTYPE html><html><body>Incognito Isolation</body></html>",
        );

        // Normal WebView sets cookie & localStorage
        let (normal_wv, normal_del) =
            harness.open_webview(WebViewOptions::new(origin_url.clone()).private(false))?;
        assert!(!normal_wv.is_private());
        harness.eval_js(
            &normal_wv,
            "document.cookie = 'normal_ck=public_val; path=/';\
             localStorage.setItem('normal_ls', 'public_secret');",
        )?;

        // Incognito WebView visits same origin -> MUST see NEITHER normal cookie nor normal localStorage
        let (priv_wv, priv_del) =
            harness.open_webview(WebViewOptions::new(origin_url.clone()).private(true))?;
        assert!(priv_wv.is_private());
        let priv_initial = harness.eval_json(
            &priv_wv,
            "return { cookie: document.cookie, ls: localStorage.getItem('normal_ls') };",
        )?;
        assert!(
            !priv_initial["cookie"].as_str().unwrap().contains("normal_ck"),
            "Normal cookie leaked into Incognito: {priv_initial}"
        );
        assert!(
            priv_initial["ls"].is_null(),
            "Normal localStorage leaked into Incognito: {priv_initial}"
        );

        // Incognito sets its own cookie & localStorage
        harness.eval_js(
            &priv_wv,
            "document.cookie = 'priv_ck=incognito_val; path=/';\
             localStorage.setItem('priv_ls', 'ephemeral_secret');",
        )?;

        // Verify Incognito sees its own data
        let priv_own = harness.eval_json(
            &priv_wv,
            "return { cookie: document.cookie, ls: localStorage.getItem('priv_ls') };",
        )?;
        assert!(priv_own["cookie"].as_str().unwrap().contains("priv_ck=incognito_val"));
        assert_eq!(priv_own["ls"], "ephemeral_secret");

        // Reload Normal WebView -> MUST NOT see Incognito cookie or localStorage
        harness.reload(&normal_wv, &normal_del)?;
        let normal_check = harness.eval_json(
            &normal_wv,
            "return {\
               cookie: document.cookie,\
               ownLs: localStorage.getItem('normal_ls'),\
               privLs: localStorage.getItem('priv_ls'),\
             };",
        )?;
        assert!(normal_check["cookie"].as_str().unwrap().contains("normal_ck=public_val"));
        assert!(!normal_check["cookie"].as_str().unwrap().contains("priv_ck"));
        assert_eq!(normal_check["ownLs"], "public_secret");
        assert!(normal_check["privLs"].is_null());

        // Clear all private browsing data via Servo's SiteDataManager
        harness.servo().site_data_manager().clear_private_data();

        // Reload Incognito WebView -> Incognito cookie & localStorage MUST be wiped!
        harness.reload(&priv_wv, &priv_del)?;
        let priv_after_clear = harness.eval_json(
            &priv_wv,
            "return { cookie: document.cookie, ls: localStorage.getItem('priv_ls') };",
        )?;
        assert!(
            !priv_after_clear["cookie"].as_str().unwrap().contains("priv_ck"),
            "Incognito cookie persisted after clear_private_data(): {priv_after_clear}"
        );
        assert!(
            priv_after_clear["ls"].is_null(),
            "Incognito localStorage persisted after clear_private_data(): {priv_after_clear}"
        );

        // Reload Normal WebView -> Normal cookie & localStorage MUST STILL persist!
        harness.reload(&normal_wv, &normal_del)?;
        let normal_after_clear = harness.eval_json(
            &normal_wv,
            "return { cookie: document.cookie, ls: localStorage.getItem('normal_ls') };",
        )?;
        assert!(
            normal_after_clear["cookie"]
                .as_str()
                .unwrap()
                .contains("normal_ck=public_val"),
            "Normal cookie was unexpectedly cleared: {normal_after_clear}"
        );
        assert_eq!(normal_after_clear["ls"], "public_secret");
        Ok(())
    });

    // -------------------------------------------------------------------------
    // 2. Manifest v2 & v3 Extensions (UserContentManager + ProtocolHandler + DNR)
    // -------------------------------------------------------------------------
    suite.run("extensions_mv2_and_mv3_content_scripts_css_war_and_dnr", || {
        let mv2_id = ext_registry
            .install_unpacked(&extension_fixture_dir("sample-mv2"))
            .map_err(|e| format!("Failed installing sample-mv2: {e}"))?;
        let mv3_id = ext_registry
            .install_unpacked(&extension_fixture_dir("sample-mv3"))
            .map_err(|e| format!("Failed installing sample-mv3: {e}"))?;
        assert!(is_valid_extension_id(&mv2_id));
        assert!(is_valid_extension_id(&mv3_id));

        let page_url = harness.server().register_html(
            "/astralis/ext-host",
            r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Extension Integration Host</title></head>
<body>
  <div id="mv2-box" class="astralis-mv2-highlight">MV2 Target</div>
  <div id="mv3-box" class="astralis-mv3-banner">MV3 Target</div>
</body>
</html>"#,
        );

        // Populate Servo's UserContentManager with MV2 & MV3 content scripts and stylesheets
        let ucm = Rc::new(UserContentManager::new(harness.servo()));
        let injections = ext_registry.injections_for_url(&page_url, false);
        assert_eq!(
            injections.len(),
            2,
            "Expected both sample-mv2 and sample-mv3 injections"
        );
        for (idx, inj) in injections.iter().enumerate() {
            for (css_idx, css_src) in inj.css.iter().enumerate() {
                let css_url = Url::parse(&format!(
                    "chrome-extension://{}/injected-{idx}-{css_idx}.css",
                    inj.extension_id
                ))
                .unwrap();
                ucm.add_stylesheet(Rc::new(UserStyleSheet::new(css_src.clone(), css_url)));
            }
            if !inj.js.is_empty() {
                ucm.add_script(Rc::new(UserScript::new(inj.js.clone(), None)));
            }
        }

        // Wire MV3 declarativeNetRequest evaluation into WebViewDelegate::load_web_resource
        let dnr_registry = ext_registry.clone();
        let dnr_delegate = Rc::new(TestWebViewDelegate::with_resource_interceptor(Rc::new(
            move |webview, load| {
                let req_url = load.request().url.as_url().clone();
                let resource_type = if load.request().is_for_main_frame {
                    ResourceType::MainFrame
                } else {
                    ResourceType::Xmlhttprequest
                };
                let mut ctx = RequestContext::new(req_url.clone(), resource_type);
                if let Some(ref referrer) = load.request().referrer_url {
                    ctx = ctx.with_initiator(referrer.as_url().clone());
                }
                if matches!(
                    dnr_registry.evaluate_network_request(&ctx, webview.is_private()),
                    NetworkRuleOutcome::Block
                ) {
                    load.intercept(WebResourceResponse::new(req_url)).cancel();
                }
            },
        )));

        let (webview, _del) = harness.open_webview(
            WebViewOptions::new(page_url.clone())
                .user_content_manager(ucm)
                .delegate(dnr_delegate),
        )?;

        let script = format!(
            r#"
            const rootDs = document.documentElement.dataset;
            const rootCs = getComputedStyle(document.documentElement);
            const mv2BoxCs = getComputedStyle(document.getElementById('mv2-box'));
            const mv3BoxCs = getComputedStyle(document.getElementById('mv3-box'));

            // Verify chrome-extension://<mv3_id>/web_accessible.txt is fetchable
            const warUrl = `chrome-extension://${{{mv3_id:?}}}/web_accessible.txt`;
            const warResp = await fetch(warUrl);
            const warText = (await warResp.text()).trim();

            // Verify MV3 DNR blocks /blocked-by-mv3
            let blockedRejected = false;
            try {{
              await fetch('/blocked-by-mv3');
            }} catch (_err) {{
              blockedRejected = true;
            }}

            // Verify higher-priority MV3 DNR allow rule permits /blocked-by-mv3/allowed
            const allowedResp = await fetch('/blocked-by-mv3/allowed');
            const allowedJson = await allowedResp.json();

            return {{
              mv2Active: rootDs.astralisMv2,
              mv2Id: rootDs.astralisMv2Id,
              mv3Active: rootDs.astralisMv3,
              mv3Id: rootDs.astralisMv3Id,
              mv2CssVar: rootCs.getPropertyValue('--astralis-mv2-css').trim(),
              mv3CssVar: rootCs.getPropertyValue('--astralis-mv3-css').trim(),
              mv2OutlineWidth: mv2BoxCs.outlineWidth,
              mv3BorderLeftWidth: mv3BoxCs.borderLeftWidth,
              warOk: warResp.ok,
              warText,
              blockedRejected,
              allowedOk: allowedResp.ok,
              allowedReached: allowedJson.reached,
            }};
            "#
        );

        let res = harness.eval_async_json(&webview, &script)?;
        assert_eq!(res["mv2Active"], "active");
        assert_eq!(res["mv2Id"], mv2_id);
        assert_eq!(res["mv3Active"], "active");
        assert_eq!(res["mv3Id"], mv3_id);
        assert_eq!(res["mv2CssVar"], "\"injected\"");
        assert_eq!(res["mv3CssVar"], "\"injected\"");
        assert_eq!(res["mv2OutlineWidth"], "2px");
        assert_eq!(res["mv3BorderLeftWidth"], "4px");
        assert_eq!(res["warOk"], true);
        assert_eq!(
            res["warText"],
            "Astralis MV3 web-accessible resource payload."
        );
        assert_eq!(res["blockedRejected"], true);
        assert_eq!(res["allowedOk"], true);
        assert_eq!(res["allowedReached"], true);

        // Verify non-WAR extension file (sw.js) is rejected for web origins
        let denied = ext_registry.resolve_extension_resource(
            "chrome-extension",
            &mv3_id,
            "sw.js",
            Some(&page_url),
        );
        assert!(
            denied.is_err(),
            "sw.js must NOT be web-accessible to arbitrary web origins"
        );

        // Verify extension popup page loads directly via chrome-extension:// protocol
        let popup_url = Url::parse(&format!("chrome-extension://{mv3_id}/popup.html")).unwrap();
        let popup_wv = harness.load_url(popup_url)?;
        let popup_status = harness.eval_string(
            &popup_wv,
            "document.getElementById('status').textContent",
        )?;
        assert_eq!(popup_status, "Manifest v3 popup loaded.");
        Ok(())
    });

    // -------------------------------------------------------------------------
    // 3. HTTPS-First Policy & Content Blocker wired into WebViewDelegate
    // -------------------------------------------------------------------------
    suite.run("https_first_policy_and_content_blocker_subresource_blocking", || {
        let https_policy = Arc::new(HttpsFirstPolicy::new(HttpsMode::HttpsFirst));
        let blocker = Arc::new(ContentBlocker::with_default_rules());
        blocker.load_rules_str("/tracker.js\n");

        // Verify HTTPS-First upgrades remote HTTP, exempts loopback & extension schemes
        let remote_http = Url::parse("http://example.com/account").unwrap();
        assert_eq!(
            https_policy.evaluate_navigation(&remote_http),
            NavigationDecision::UpgradeTo(Url::parse("https://example.com/account").unwrap())
        );
        let loopback_http = harness.server().url_a("/");
        assert_eq!(
            https_policy.evaluate_navigation(&loopback_http),
            NavigationDecision::Allow
        );
        let ext_scheme = Url::parse("chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html").unwrap();
        assert_eq!(
            https_policy.evaluate_navigation(&ext_scheme),
            NavigationDecision::Allow
        );

        // Verify default tracker list blocks known ad networks
        let tracker_domain = Url::parse("https://doubleclick.net/pagead/js/adsbygoogle.js").unwrap();
        assert!(matches!(
            blocker.should_block(&tracker_domain, Some(&Url::parse("https://news.example").unwrap())),
            BlockDecision::Block { .. }
        ));

        let page_url = harness.server().register_html(
            "/astralis/blocker-test",
            r#"<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <script src="/tracker.js"></script>
  <script src="/normal.js"></script>
</head>
<body>Content Blocker Test</body>
</html>"#,
        );

        let policy_clone = https_policy.clone();
        let blocker_clone = blocker.clone();
        let security_delegate = Rc::new(TestWebViewDelegate::with_resource_interceptor(Rc::new(
            move |webview, load| {
                let req_url = load.request().url.as_url().clone();
                if load.request().is_for_main_frame {
                    if matches!(
                        policy_clone.evaluate_navigation_in_context(&req_url, webview.is_private()),
                        NavigationDecision::Block { .. }
                    ) {
                        load.intercept(WebResourceResponse::new(req_url)).cancel();
                    }
                } else {
                    let page_origin = load
                        .request()
                        .referrer_url
                        .as_ref()
                        .map(|u| u.as_url().clone());
                    if matches!(
                        blocker_clone.should_block(&req_url, page_origin.as_ref()),
                        BlockDecision::Block { .. }
                    ) {
                        load.intercept(WebResourceResponse::new(req_url)).cancel();
                    }
                }
            },
        )));

        let (webview, _del) = harness.open_webview(
            WebViewOptions::new(page_url).delegate(security_delegate),
        )?;

        let res = harness.eval_json(
            &webview,
            "return {\
               trackerLoaded: window.__trackerLoaded === true,\
               normalLoaded: window.__normalScriptLoaded === true,\
             };",
        )?;
        assert_eq!(res["trackerLoaded"], false, "/tracker.js MUST be blocked");
        assert_eq!(res["normalLoaded"], true, "/normal.js MUST load cleanly");
        assert!(
            blocker.blocked_count() >= 1,
            "Expected ContentBlocker::blocked_count >= 1"
        );
        Ok(())
    });

    // -------------------------------------------------------------------------
    // 4. Passkeys (ES256 & Ed25519), Encrypted Storage & Theme CSS Integration
    // -------------------------------------------------------------------------
    suite.run("passkeys_vault_encrypted_storage_and_theme_css", || {
        let dir = tempdir().map_err(|e| format!("tempdir failed: {e}"))?;

        // A. WebAuthn / FIDO2 ES256 & Ed25519 passkeys + .avault encrypted persistence
        let mut vault = Vault::new();
        let pw_secret = "Ultra-Secret-Astralis-Password-99!";
        vault.add_password(PasswordEntry {
            id: String::new(),
            title: "Astralis Test".into(),
            origin: String::new(),
            url: "https://auth.astralis.test/login".into(),
            username: "commander".into(),
            password: pw_secret.into(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            notes: "vault integration check".into(),
            tags: vec!["integration".into()],
            created_at: String::new(),
            updated_at: String::new(),
        });

        let (mut es256_pk, es256_create) = vault
            .create_passkey(CreatePasskeyRequest {
                rp_id: "astralis.test".into(),
                rp_name: "Astralis Test RP".into(),
                origin: "https://auth.astralis.test".into(),
                user_id: b"uid-es256".to_vec(),
                user_name: "commander".into(),
                user_display_name: "Commander".into(),
                challenge: b"reg-chal-es256".to_vec(),
                algorithm: PasskeyAlgorithm::Es256,
                discoverable: true,
                backup_eligible: true,
                cross_origin: false,
            })
            .map_err(|e| format!("ES256 create_passkey failed: {e}"))?;
        assert_eq!(es256_create.public_key_algorithm, -7);

        let (mut ed25519_pk, ed25519_create) = vault
            .create_passkey(CreatePasskeyRequest {
                rp_id: "astralis.test".into(),
                rp_name: "Astralis Test RP".into(),
                origin: "https://auth.astralis.test".into(),
                user_id: b"uid-ed25519".to_vec(),
                user_name: "navigator".into(),
                user_display_name: "Navigator".into(),
                challenge: b"reg-chal-ed25519".to_vec(),
                algorithm: PasskeyAlgorithm::Ed25519,
                discoverable: true,
                backup_eligible: false,
                cross_origin: false,
            })
            .map_err(|e| format!("Ed25519 create_passkey failed: {e}"))?;
        assert_eq!(ed25519_create.public_key_algorithm, -8);

        // Sign & cryptographically verify ES256 and Ed25519 assertions
        let es256_req = AssertPasskeyRequest {
            rp_id: "astralis.test".into(),
            origin: "https://auth.astralis.test".into(),
            challenge: b"login-chal-es256-001".to_vec(),
            cross_origin: false,
        };
        let es256_assert = get_assertion(&mut es256_pk, es256_req.clone())
            .map_err(|e| format!("ES256 get_assertion failed: {e}"))?;
        assert!(
            verify_assertion(&es256_pk, &es256_req, &es256_assert)
                .map_err(|e| format!("ES256 verify failed: {e}"))?
        );

        let ed25519_req = AssertPasskeyRequest {
            rp_id: "astralis.test".into(),
            origin: "https://auth.astralis.test".into(),
            challenge: b"login-chal-ed25519-002".to_vec(),
            cross_origin: false,
        };
        let ed25519_assert = get_assertion(&mut ed25519_pk, ed25519_req.clone())
            .map_err(|e| format!("Ed25519 get_assertion failed: {e}"))?;
        assert!(
            verify_assertion(&ed25519_pk, &ed25519_req, &ed25519_assert)
                .map_err(|e| format!("Ed25519 verify failed: {e}"))?
        );

        // Tampered challenge MUST fail cryptographic verification
        let bad_req = AssertPasskeyRequest {
            challenge: b"wrong-challenge".to_vec(),
            ..ed25519_req
        };
        assert!(
            !verify_assertion(&ed25519_pk, &bad_req, &ed25519_assert)
                .map_err(|e| format!("verify_assertion error: {e}"))?
        );

        // Persist .avault and assert ZERO plaintext leakage on disk
        let vault_path = dir.path().join("astralis.avault");
        vault
            .save_with_params(&vault_path, "master-passphrase-123!", KdfParams::for_tests())
            .map_err(|e| format!("vault save failed: {e}"))?;
        let vault_disk = std::fs::read_to_string(&vault_path).unwrap();
        assert!(!vault_disk.contains(pw_secret));
        assert!(!vault_disk.contains("commander"));
        assert!(!vault_disk.contains(&es256_pk.private_key_pkcs8_b64));
        assert!(!vault_disk.contains(&ed25519_pk.private_key_pkcs8_b64));
        let reopened_vault = Vault::open(&vault_path, "master-passphrase-123!")
            .map_err(|e| format!("vault reopen failed: {e}"))?;
        assert_eq!(reopened_vault.passwords().len(), 1);
        assert_eq!(reopened_vault.passkeys().len(), 2);

        // B. Encrypted Cookie Store + Encrypted HTTP Cache Store (zero plaintext leakage on disk)
        let master_key = MasterKey::generate();
        let cookie_path = dir.path().join("cookies.aenc");
        let cache_dir = dir.path().join("http_cache");

        let cookie_store = EncryptedCookieStore::load_or_create(
            &cookie_path,
            master_key.derive_subkey("astralis.storage.cookies.v1"),
        )
        .map_err(|e| format!("cookie store open failed: {e}"))?;
        let sensitive_cookie_url = Url::parse("https://secure.astralis.test/dashboard").unwrap();
        cookie_store
            .set_from_header(
                &sensitive_cookie_url,
                "astralis_session_id=TOP_SECRET_COOKIE_TOKEN_XYZ; Path=/; Secure; HttpOnly",
            )
            .map_err(|e| format!("set_from_header failed: {e}"))?;
        cookie_store
            .save()
            .map_err(|e| format!("cookie store save failed: {e}"))?;

        let cache_store = EncryptedCacheStore::open(
            &cache_dir,
            master_key.derive_subkey("astralis.storage.cache.v1"),
            8 * 1024 * 1024,
        )
        .map_err(|e| format!("cache store open failed: {e}"))?;
        let cached_url = Url::parse("https://secure.astralis.test/api/profile").unwrap();
        let cached_body = b"SENSITIVE_CACHED_BODY_PAYLOAD_424242";
        cache_store
            .put(
                &cached_url,
                CacheEntryMeta {
                    url: cached_url.to_string(),
                    status: 200,
                    content_type: Some("text/plain".into()),
                    headers: vec![("x-secret".into(), "HIDDEN_HEADER_VALUE".into())],
                    etag: Some("\"v1\"".into()),
                    last_modified: None,
                    cached_at_unix: 1_800_000_000,
                    max_age_secs: Some(3600),
                    body_len: cached_body.len(),
                },
                cached_body,
            )
            .map_err(|e| format!("cache put failed: {e}"))?;

        // Scan ALL files in temp dir and confirm ZERO plaintext leakage!
        let forbidden_markers: &[&[u8]] = &[
            b"astralis_session_id",
            b"TOP_SECRET_COOKIE_TOKEN_XYZ",
            b"SENSITIVE_CACHED_BODY_PAYLOAD_424242",
            b"HIDDEN_HEADER_VALUE",
            b"secure.astralis.test",
        ];
        let mut scanned_files = 0usize;
        let mut stack = vec![dir.path().to_path_buf()];
        while let Some(cur) = stack.pop() {
            for entry in std::fs::read_dir(&cur).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    scanned_files += 1;
                    let raw = std::fs::read(&p).unwrap();
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    for marker in forbidden_markers {
                        assert!(
                            !raw.windows(marker.len()).any(|w| w == *marker),
                            "Plaintext marker {:?} leaked in on-disk file {}",
                            String::from_utf8_lossy(marker),
                            p.display()
                        );
                        assert!(
                            !name.contains("secure.astralis.test"),
                            "Plaintext hostname leaked in cache filename: {name}"
                        );
                    }
                }
            }
        }
        assert!(scanned_files >= 3, "Expected vault + cookie + cache files on disk");

        // Reopen stores with the same MasterKey and verify exact roundtrip recovery
        let reopened_cookies = EncryptedCookieStore::load_or_create(
            &cookie_path,
            master_key.derive_subkey("astralis.storage.cookies.v1"),
        )
        .map_err(|e| format!("cookie store reopen failed: {e}"))?;
        let hdr = reopened_cookies
            .cookie_header_for_url(&sensitive_cookie_url, true)
            .unwrap_or_default();
        assert_eq!(hdr, "astralis_session_id=TOP_SECRET_COOKIE_TOKEN_XYZ");

        let reopened_cache = EncryptedCacheStore::open(
            &cache_dir,
            master_key.derive_subkey("astralis.storage.cache.v1"),
            8 * 1024 * 1024,
        )
        .map_err(|e| format!("cache store reopen failed: {e}"))?;
        let (meta, body) = reopened_cache
            .get_at(&cached_url, 1_800_000_100)
            .map_err(|e| format!("cache get failed: {e}"))?
            .expect("Expected encrypted cache hit");
        assert_eq!(meta.status, 200);
        assert_eq!(body.as_slice(), cached_body);

        // C. ThemeManager CSS variable generation rendered in a live Servo WebView
        let theme_mgr = ThemeManager::new();
        let normal_css = theme_mgr.to_css_variables(false);
        let incognito_css = theme_mgr.to_css_variables(true);
        assert_ne!(
            normal_css, incognito_css,
            "Normal and incognito theme CSS variables should be visually distinct"
        );
        let themed_view = harness.load_html(&format!(
            "<!DOCTYPE html><html><head><style>{normal_css}</style></head>\
             <body><div id=\"themed\" style=\"background: var(--astralis-bg); color: var(--astralis-text-primary);\">Themed</div></body></html>"
        ))?;
        let themed_bg = harness.eval_string(
            &themed_view,
            "getComputedStyle(document.getElementById('themed')).backgroundColor",
        )?;
        assert!(
            themed_bg.starts_with("rgb("),
            "Expected resolved RGB color from Astralis theme CSS variables, got {themed_bg}"
        );
        Ok(())
    });

    suite.finish();
}
