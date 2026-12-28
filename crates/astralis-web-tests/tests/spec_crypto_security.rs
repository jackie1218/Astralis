//! Web-Spec Conformance Suite 5: WebCrypto API, CORS, Content-Security-Policy,
//! Referrer-Policy & Secure Contexts.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};
use http::StatusCode;

#[test]
fn spec_crypto_security_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("spec_crypto_security");
    let origin_b = harness.server().origin_b();

    suite.run("secure_context_loopback_is_true", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>SecureContext</body></html>")?;
        let res = harness.eval_json(
            &view,
            r#"
            return {
              isSecureContext: window.isSecureContext,
              hasSubtle: Boolean(window.crypto && window.crypto.subtle),
              origin: location.origin,
            };
            "#,
        )?;
        assert_eq!(res["isSecureContext"], true);
        assert_eq!(res["hasSubtle"], true);
        assert!(res["origin"].as_str().unwrap().starts_with("http://127.0.0.1:"));
        Ok(())
    });

    suite.run("crypto_get_random_values_and_random_uuid", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>CryptoRNG</body></html>")?;
        let res = harness.eval_json(
            &view,
            r#"
            const buf1 = new Uint8Array(32);
            const buf2 = new Uint8Array(32);
            crypto.getRandomValues(buf1);
            crypto.getRandomValues(buf2);

            const nonZero1 = buf1.some(b => b !== 0);
            const different = buf1.some((b, i) => b !== buf2[i]);

            const u1 = crypto.randomUUID();
            const u2 = crypto.randomUUID();
            const uuidV4Re = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

            return {
              nonZero1,
              different,
              u1,
              u2,
              u1Valid: uuidV4Re.test(u1),
              u2Valid: uuidV4Re.test(u2),
              uuidsDistinct: u1 !== u2,
            };
            "#,
        )?;
        assert_eq!(res["nonZero1"], true);
        assert_eq!(res["different"], true);
        assert_eq!(res["u1Valid"], true);
        assert_eq!(res["u2Valid"], true);
        assert_eq!(res["uuidsDistinct"], true);
        Ok(())
    });

    suite.run("crypto_subtle_digest_sha256_and_sha512_nist_vectors", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>Digest</body></html>")?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const toHex = buf => Array.from(new Uint8Array(buf))
              .map(b => b.toString(16).padStart(2, '0'))
              .join('');

            const enc = new TextEncoder();
            const sha256Abc = toHex(await crypto.subtle.digest('SHA-256', enc.encode('abc')));
            const sha256Empty = toHex(await crypto.subtle.digest('SHA-256', enc.encode('')));
            const sha512Abc = toHex(await crypto.subtle.digest('SHA-512', enc.encode('abc')));
            const sha512Empty = toHex(await crypto.subtle.digest('SHA-512', enc.encode('')));

            return { sha256Abc, sha256Empty, sha512Abc, sha512Empty };
            "#,
        )?;

        // Official NIST FIPS 180-4 test vectors
        assert_eq!(
            res["sha256Abc"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            res["sha256Empty"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            res["sha512Abc"],
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            res["sha512Empty"],
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        Ok(())
    });

    suite.run("crypto_subtle_aes_gcm_256_roundtrip_and_tamper_rejection", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>AES-GCM</body></html>")?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const key = await crypto.subtle.generateKey(
              { name: 'AES-GCM', length: 256 },
              true,
              ['encrypt', 'decrypt']
            );
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const aad = new TextEncoder().encode('astralis-aad-v1');
            const plaintext = 'Confidential WebCrypto AES-256-GCM message!';
            const ciphertext = await crypto.subtle.encrypt(
              { name: 'AES-GCM', iv, additionalData: aad },
              key,
              new TextEncoder().encode(plaintext)
            );

            const decryptedBuf = await crypto.subtle.decrypt(
              { name: 'AES-GCM', iv, additionalData: aad },
              key,
              ciphertext
            );
            const decrypted = new TextDecoder().decode(decryptedBuf);

            // Tampering with a single ciphertext bit MUST fail authentication
            const tampered = new Uint8Array(ciphertext.slice(0));
            tampered[0] ^= 0x01;
            let tamperRejected = false;
            try {
              await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv, additionalData: aad },
                key,
                tampered
              );
            } catch (_e) {
              tamperRejected = true;
            }

            // Wrong AAD MUST also fail authentication
            let wrongAadRejected = false;
            try {
              await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('wrong-aad') },
                key,
                ciphertext
              );
            } catch (_e) {
              wrongAadRejected = true;
            }

            return {
              matches: decrypted === plaintext,
              ciphertextLen: ciphertext.byteLength,
              tamperRejected,
              wrongAadRejected,
            };
            "#,
        )?;

        assert_eq!(res["matches"], true);
        assert!(res["ciphertextLen"].as_u64().unwrap() > 16);
        assert_eq!(res["tamperRejected"], true);
        assert_eq!(res["wrongAadRejected"], true);
        Ok(())
    });

    suite.run("crypto_subtle_hmac_sha256_sign_and_verify", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>HMAC</body></html>")?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const key = await crypto.subtle.generateKey(
              { name: 'HMAC', hash: 'SHA-256' },
              true,
              ['sign', 'verify']
            );
            const data = new TextEncoder().encode('authenticate-this-payload');
            const sig = await crypto.subtle.sign('HMAC', key, data);
            const valid = await crypto.subtle.verify('HMAC', key, sig, data);
            const invalidForModifiedData = await crypto.subtle.verify(
              'HMAC',
              key,
              sig,
              new TextEncoder().encode('authenticate-this-payload!')
            );
            return {
              sigLen: sig.byteLength,
              valid,
              invalidForModifiedData,
            };
            "#,
        )?;

        assert_eq!(res["sigLen"], 32);
        assert_eq!(res["valid"], true);
        assert_eq!(res["invalidForModifiedData"], false);
        Ok(())
    });

    suite.run("crypto_subtle_ecdsa_p256_keygen_sign_and_verify", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>ECDSA</body></html>")?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const keyPair = await crypto.subtle.generateKey(
              { name: 'ECDSA', namedCurve: 'P-256' },
              true,
              ['sign', 'verify']
            );
            const msg = new TextEncoder().encode('Astralis ECDSA P-256 signature test');
            const sig = await crypto.subtle.sign(
              { name: 'ECDSA', hash: { name: 'SHA-256' } },
              keyPair.privateKey,
              msg
            );
            const valid = await crypto.subtle.verify(
              { name: 'ECDSA', hash: { name: 'SHA-256' } },
              keyPair.publicKey,
              sig,
              msg
            );
            const badMsgValid = await crypto.subtle.verify(
              { name: 'ECDSA', hash: { name: 'SHA-256' } },
              keyPair.publicKey,
              sig,
              new TextEncoder().encode('tampered message')
            );
            return {
              sigLen: sig.byteLength,
              valid,
              badMsgValid,
            };
            "#,
        )?;

        assert_eq!(res["sigLen"], 64);
        assert_eq!(res["valid"], true);
        assert_eq!(res["badMsgValid"], false);
        Ok(())
    });

    suite.run("crypto_subtle_pbkdf2_derive_bits", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>PBKDF2</body></html>")?;
        let res = harness.eval_async_json(
            &view,
            r#"
            const enc = new TextEncoder();
            const toHex = buf => Array.from(new Uint8Array(buf))
              .map(b => b.toString(16).padStart(2, '0'))
              .join('');

            const baseKey = await crypto.subtle.importKey(
              'raw',
              enc.encode('password'),
              'PBKDF2',
              false,
              ['deriveBits']
            );
            // RFC 6070 / PBKDF2-HMAC-SHA256 test vector: password="password", salt="salt", c=1, dkLen=32
            const bits = await crypto.subtle.deriveBits(
              {
                name: 'PBKDF2',
                salt: enc.encode('salt'),
                iterations: 1,
                hash: 'SHA-256',
              },
              baseKey,
              256
            );
            return { hex: toHex(bits), byteLen: bits.byteLength };
            "#,
        )?;

        assert_eq!(res["byteLen"], 32);
        assert_eq!(
            res["hex"],
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        Ok(())
    });

    suite.run("cors_cross_origin_allow_succeeds_and_deny_rejects", || {
        let view = harness.load_html("<!DOCTYPE html><html><body>CORS</body></html>")?;
        let script = format!(
            r#"
            const originB = {origin_b:?};

            // Cross-origin fetch to /api/cors-allow MUST succeed
            const allowResp = await fetch(`${{originB}}/api/cors-allow`);
            const allowData = await allowResp.json();

            // Cross-origin fetch to /api/cors-deny MUST reject with TypeError
            let denyRejected = false;
            let denyErrorName = null;
            try {{
              await fetch(`${{originB}}/api/cors-deny`);
            }} catch (err) {{
              denyRejected = true;
              denyErrorName = err && err.name ? err.name : String(err);
            }}

            return {{
              allowOk: allowResp.ok,
              allowData,
              denyRejected,
              denyErrorName,
            }};
            "#
        );
        let res = harness.eval_async_json(&view, &script)?;
        assert_eq!(res["allowOk"], true);
        assert_eq!(res["allowData"]["cors"], "allowed");
        assert_eq!(res["allowData"]["origin"], "origin-b");
        assert_eq!(res["denyRejected"], true);
        assert_eq!(res["denyErrorName"], "TypeError");
        Ok(())
    });

    suite.run("csp_strict_nonce_executes_and_unauthorized_inline_blocked", || {
        let csp_url = harness.server().url_a("/api/csp-strict");
        let view = harness.load_url(csp_url)?;
        let res = harness.eval_json(
            &view,
            r#"
            return {
              nonceRan: window.__cspNonceRan === true,
              inlineBlocked: window.__cspInlineRan === undefined,
            };
            "#,
        )?;
        assert_eq!(res["nonceRan"], true);
        assert_eq!(res["inlineBlocked"], true);
        Ok(())
    });

    suite.run("referrer_policy_no_referrer_suppresses_referer_header", || {
        let no_ref_url = harness.server().register_route(
            "/security/no-referrer",
            StatusCode::OK,
            "text/html; charset=utf-8",
            vec![("Referrer-Policy".into(), "no-referrer".into())],
            b"<!DOCTYPE html><html><body>No Referrer</body></html>".to_vec(),
        );
        let unsafe_url = harness.server().register_route(
            "/security/unsafe-url",
            StatusCode::OK,
            "text/html; charset=utf-8",
            vec![("Referrer-Policy".into(), "unsafe-url".into())],
            b"<!DOCTYPE html><html><body>Unsafe URL Referrer</body></html>".to_vec(),
        );

        let no_ref_view = harness.load_url(no_ref_url)?;
        let no_ref_script = format!(
            "return await (await fetch({origin_b:?} + '/api/referrer')).json();"
        );
        let no_ref_res = harness.eval_async_json(&no_ref_view, &no_ref_script)?;
        assert!(
            no_ref_res["referer"].is_null(),
            "Referrer-Policy: no-referrer must suppress Referer header, got: {no_ref_res}"
        );

        let unsafe_view = harness.load_url(unsafe_url)?;
        let unsafe_res = harness.eval_async_json(&unsafe_view, &no_ref_script)?;
        let ref_val = unsafe_res["referer"]
            .as_str()
            .expect("unsafe-url policy should send Referer header");
        assert!(
            ref_val.contains("/security/unsafe-url"),
            "Expected full Referer URL under unsafe-url policy, got: {ref_val}"
        );
        Ok(())
    });

    suite.finish();
}
