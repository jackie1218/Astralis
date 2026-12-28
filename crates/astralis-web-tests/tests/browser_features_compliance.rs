//! Browser Features, Privacy Controls, Popup Blocker, WebRTC Non-Hanging, and W3C EME
//! Compliance Test Suite.
//!
//! Automated headless Servo conformance coverage modeled after real-world browser capability
//! test suites including:
//! - `https://thetest.com/tests/browser` (hardware/environment matrix, privacy signals,
//!   modern web APIs, popup blocking, and Media Capabilities)
//! - `https://testyourbrowser.com/` (HTML5 `draggable` support, WebRTC non-hanging offer
//!   settlement, Geolocation/Notifications/Sanitizer/WakeLock/Clipboard security)
//! - W3C Encrypted Media Extensions (EME): full `org.w3.clearkey` lifecycle and honest
//!   `NotSupportedError` rejection for `com.widevine.alpha`.

use astralis_web_tests::{SpecHarness, SpecSuiteRunner};

#[test]
fn browser_features_compliance_suite() {
    let harness = SpecHarness::new();
    let mut suite = SpecSuiteRunner::new("browser_features_compliance");

    suite.run("thetest_com_environment_and_privacy_matrix", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"></head><body></body></html>",
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const echoResp = await fetch('/api/echo');
            const echoData = await echoResp.json();
            const headers = echoData.headers || {};

            const mediaCaps = await navigator.mediaCapabilities.decodingInfo({
              type: 'file',
              audio: {
                contentType: 'audio/mp4; codecs="mp4a.40.2"',
                channels: '2',
                bitrate: 128000,
                samplerate: 48000,
              },
            });

            const clipPerm = await navigator.permissions.query({ name: 'clipboard-read' });

            // Verify CompressionStream / DecompressionStream gzip round-trip.
            const sampleText = 'Astralis browser features compliance payload';
            const compressedStream = new Blob([sampleText])
              .stream()
              .pipeThrough(new CompressionStream('gzip'))
              .pipeThrough(new DecompressionStream('gzip'));
            const roundTripped = await new Response(compressedStream).text();

            return {
              isSecureContext: window.isSecureContext,
              hardwareConcurrency: navigator.hardwareConcurrency,
              deviceMemory: navigator.deviceMemory,
              globalPrivacyControl: navigator.globalPrivacyControl,
              doNotTrack: navigator.doNotTrack,
              maxTouchPoints: navigator.maxTouchPoints,
              secGpcHeader: headers['sec-gpc'] ?? null,
              dntHeader: headers['dnt'] ?? null,
              hasCompressionStream: typeof CompressionStream === 'function',
              hasDecompressionStream: typeof DecompressionStream === 'function',
              compressionRoundTripOk: roundTripped === sampleText,
              hasBroadcastChannel: typeof BroadcastChannel === 'function',
              hasURLPattern: typeof URLPattern === 'function',
              hasSanitizer: typeof window.Sanitizer === 'function',
              hasGeolocation: Boolean(navigator.geolocation && typeof navigator.geolocation.getCurrentPosition === 'function'),
              hasNotification: typeof window.Notification === 'function',
              hasWakeLock: Boolean(navigator.wakeLock && typeof navigator.wakeLock.request === 'function'),
              mediaCapsTypesOk:
                mediaCaps !== null &&
                typeof mediaCaps === 'object' &&
                typeof mediaCaps.supported === 'boolean' &&
                typeof mediaCaps.smooth === 'boolean' &&
                typeof mediaCaps.powerEfficient === 'boolean',
              clipPermState: clipPerm ? clipPerm.state : null,
            };
            "#,
        )?;

        assert_eq!(res["isSecureContext"], true, "expected Secure Context on loopback test server");
        let hc = res["hardwareConcurrency"]
            .as_u64()
            .ok_or_else(|| format!("expected numeric hardwareConcurrency, got {res}"))?;
        assert!(hc >= 1, "hardwareConcurrency must be >= 1, got {hc}");

        let dm = res["deviceMemory"]
            .as_f64()
            .ok_or_else(|| format!("expected numeric navigator.deviceMemory, got {res}"))?;
        let valid_buckets = [0.25_f64, 0.5, 1.0, 2.0, 4.0, 8.0];
        assert!(
            valid_buckets.iter().any(|&b| (dm - b).abs() < 1e-9),
            "navigator.deviceMemory must be quantized to {{0.25, 0.5, 1, 2, 4, 8}}, got {dm}"
        );

        assert_eq!(res["globalPrivacyControl"], true, "expected navigator.globalPrivacyControl === true");
        assert!(res["doNotTrack"].is_null(), "expected navigator.doNotTrack === null when DNT pref is false, got {}", res["doNotTrack"]);
        assert_eq!(res["secGpcHeader"], "1", "expected Sec-GPC: 1 HTTP header when GPC is enabled");
        assert!(res["dntHeader"].is_null(), "expected no DNT HTTP header when DNT is disabled");

        let max_touch = res["maxTouchPoints"]
            .as_i64()
            .ok_or_else(|| format!("expected numeric navigator.maxTouchPoints, got {res}"))?;
        assert!(max_touch >= 0, "navigator.maxTouchPoints must be >= 0, got {max_touch}");

        assert_eq!(res["hasCompressionStream"], true);
        assert_eq!(res["hasDecompressionStream"], true);
        assert_eq!(res["compressionRoundTripOk"], true);
        assert_eq!(res["hasBroadcastChannel"], true);
        assert_eq!(res["hasURLPattern"], true);
        assert_eq!(res["hasSanitizer"], true);
        assert_eq!(res["hasGeolocation"], true);
        assert_eq!(res["hasNotification"], true);
        assert_eq!(res["hasWakeLock"], true);
        assert_eq!(res["mediaCapsTypesOk"], true, "mediaCapabilities.decodingInfo() must resolve to boolean info fields");

        let clip_state = res["clipPermState"]
            .as_str()
            .ok_or_else(|| format!("expected clipboard-read PermissionStatus.state, got {res}"))?;
        assert!(
            matches!(clip_state, "granted" | "denied" | "prompt"),
            "unexpected clipboard-read permission state: {clip_state}"
        );

        Ok(())
    });

    suite.run("testyourbrowser_html5_and_webrtc_non_hanging", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"></head><body></body></html>",
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            // 1. HTML5 HTMLElement.draggable defaults & attribute reflection.
            const div = document.createElement('div');
            const span = document.createElement('span');
            const aNoHref = document.createElement('a');
            const aWithHref = document.createElement('a');
            aWithHref.href = 'https://example.com/';
            const img = document.createElement('img');

            const defaults = {
              divDraggable: div.draggable,
              inSpan: 'draggable' in span,
              spanDraggable: span.draggable,
              aNoHrefDraggable: aNoHref.draggable,
              aWithHrefDraggable: aWithHref.draggable,
              imgDraggable: img.draggable,
            };

            div.draggable = true;
            const afterSetTrue = {
              prop: div.draggable,
              attr: div.getAttribute('draggable'),
            };
            div.draggable = false;
            const afterSetFalse = {
              prop: div.draggable,
              attr: div.getAttribute('draggable'),
            };
            img.draggable = false;
            const imgAfterSetFalse = {
              prop: img.draggable,
              attr: img.getAttribute('draggable'),
            };

            // 2. WebRTC RTCPeerConnection exists & createOffer() settles promptly (never hangs!).
            const hasRTCPeerConnection = typeof RTCPeerConnection === 'function';
            let webrtcTimedOut = false;
            let webrtcSettled = false;
            let webrtcRejected = false;
            let webrtcError = null;
            if (hasRTCPeerConnection) {
              const pc = new RTCPeerConnection();
              const timeoutSentinel = Symbol('timeout');
              const outcome = await Promise.race([
                pc.createOffer().then(
                  (offer) => ({ kind: 'resolved', hasSdp: Boolean(offer && offer.sdp) }),
                  (err) => ({
                    kind: 'rejected',
                    err: err && err.name ? `${err.name}: ${err.message || ''}` : String(err),
                  })
                ),
                new Promise((resolve) => setTimeout(() => resolve({ kind: timeoutSentinel }), 4000)),
              ]);
              try {
                pc.close();
              } catch (_) {}
              if (outcome.kind === timeoutSentinel) {
                webrtcTimedOut = true;
              } else {
                webrtcSettled = true;
                webrtcRejected = outcome.kind === 'rejected';
                webrtcError = outcome.err || null;
              }
            }

            // 3. Async Clipboard security check: readText() rejects with NotAllowedError without user activation.
            let clipboardErrName = null;
            try {
              await navigator.clipboard.readText();
            } catch (e) {
              clipboardErrName = e && e.name ? e.name : String(e);
            }

            // 4. Popup blocker: unprompted window.open() without user activation must return null.
            const popupWin = window.open('https://example.com/', '_blank');
            const popupBlocked = popupWin === null;
            if (popupWin && typeof popupWin.close === 'function') {
              popupWin.close();
            }

            return {
              defaults,
              afterSetTrue,
              afterSetFalse,
              imgAfterSetFalse,
              hasRTCPeerConnection,
              webrtcTimedOut,
              webrtcSettled,
              webrtcRejected,
              webrtcError,
              clipboardErrName,
              popupBlocked,
            };
            "#,
        )?;

        assert_eq!(res["defaults"]["divDraggable"], false);
        assert_eq!(res["defaults"]["inSpan"], true);
        assert_eq!(res["defaults"]["spanDraggable"], false);
        assert_eq!(res["defaults"]["aNoHrefDraggable"], false);
        assert_eq!(res["defaults"]["aWithHrefDraggable"], true);
        assert_eq!(res["defaults"]["imgDraggable"], true);

        assert_eq!(res["afterSetTrue"]["prop"], true);
        assert_eq!(res["afterSetTrue"]["attr"], "true");
        assert_eq!(res["afterSetFalse"]["prop"], false);
        assert_eq!(res["afterSetFalse"]["attr"], "false");
        assert_eq!(res["imgAfterSetFalse"]["prop"], false);
        assert_eq!(res["imgAfterSetFalse"]["attr"], "false");

        assert_eq!(res["hasRTCPeerConnection"], true);
        assert_eq!(
            res["webrtcTimedOut"], false,
            "RTCPeerConnection.createOffer() hung instead of settling promptly"
        );
        assert_eq!(res["webrtcSettled"], true);
        assert_eq!(
            res["webrtcRejected"], true,
            "expected DummyWebRtcController createOffer() to reject cleanly rather than hang (got {res})"
        );

        assert_eq!(
            res["clipboardErrName"], "NotAllowedError",
            "navigator.clipboard.readText() must reject with NotAllowedError without transient user activation"
        );
        assert_eq!(
            res["popupBlocked"], true,
            "unprompted window.open() must be blocked (return null) when dom_popup_blocker_enabled is true"
        );

        Ok(())
    });

    suite.run("w3c_eme_clearkey_and_widevine_honesty", || {
        let view = harness.load_html(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"></head><body><video id=\"v\"></video></body></html>",
        )?;

        let res = harness.eval_async_json(
            &view,
            r#"
            const kidBytes = new Uint8Array([
              0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
              0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            ]);
            const kidB64Url = 'AAECAwQFBgcICQoLDA0ODw';
            const keyB64Url = 'EBESExQVFhcYGRobHB0eHw';

            // 1. Verify ClearKey (`org.w3.clearkey`) end-to-end EME lifecycle.
            const access = await navigator.requestMediaKeySystemAccess('org.w3.clearkey', [
              {
                initDataTypes: ['keyids', 'cenc'],
                sessionTypes: ['temporary'],
                audioCapabilities: [{ contentType: 'audio/mp4; codecs="mp4a.40.2"' }],
              },
            ]);
            const cfg = access.getConfiguration();
            const keys = await access.createMediaKeys();

            const video = document.getElementById('v');
            await video.setMediaKeys(keys);
            const mediaKeysAttached = video.mediaKeys === keys;

            const session = keys.createSession('temporary');

            const messagePromise = new Promise((resolve, reject) => {
              const timer = setTimeout(() => reject(new Error('timed out waiting for EME message event')), 5000);
              session.addEventListener('message', (ev) => {
                clearTimeout(timer);
                const text = new TextDecoder().decode(new Uint8Array(ev.message));
                resolve({
                  messageType: ev.messageType,
                  payload: JSON.parse(text),
                });
              }, { once: true });
            });

            const initData = new TextEncoder().encode(JSON.stringify({ kids: [kidB64Url] }));
            await session.generateRequest('keyids', initData);
            const msgEvent = await messagePromise;
            const sessionIdNonEmpty = typeof session.sessionId === 'string' && session.sessionId.length > 0;

            const statusChangePromise = new Promise((resolve, reject) => {
              const timer = setTimeout(() => reject(new Error('timed out waiting for keystatuseschange')), 5000);
              session.addEventListener('keystatuseschange', () => {
                clearTimeout(timer);
                resolve(true);
              }, { once: true });
            });

            const jwkLicense = new TextEncoder().encode(
              JSON.stringify({
                keys: [
                  {
                    kty: 'oct',
                    kid: kidB64Url,
                    k: keyB64Url,
                  },
                ],
              })
            );
            await session.update(jwkLicense);
            const statusChangeFired = await statusChangePromise;

            const keyStatusesSize = session.keyStatuses.size;
            const keyStatusesHas = session.keyStatuses.has(kidBytes);
            const keyStatusesGet = session.keyStatuses.get(kidBytes);

            await session.close();
            await session.closed;
            const closedResolved = true;

            await video.setMediaKeys(null);
            const mediaKeysCleared = video.mediaKeys === null;

            // 2. Verify Widevine (`com.widevine.alpha`) honestly rejects with NotSupportedError.
            let widevineErrName = null;
            try {
              await navigator.requestMediaKeySystemAccess('com.widevine.alpha', [
                {
                  initDataTypes: ['cenc'],
                  sessionTypes: ['temporary'],
                  videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }],
                },
              ]);
            } catch (e) {
              widevineErrName = e && e.name ? e.name : String(e);
            }

            // 3. Verify empty supportedConfigurations rejects with TypeError per W3C EME.
            let emptyConfigErrName = null;
            try {
              await navigator.requestMediaKeySystemAccess('org.w3.clearkey', []);
            } catch (e) {
              emptyConfigErrName = e && e.name ? e.name : String(e);
            }

            return {
              keySystem: access.keySystem,
              cfgInitDataTypes: cfg.initDataTypes || [],
              cfgSessionTypes: cfg.sessionTypes || [],
              mediaKeysAttached,
              sessionIdNonEmpty,
              messageType: msgEvent.messageType,
              messagePayloadType: msgEvent.payload && msgEvent.payload.type,
              messagePayloadKids: (msgEvent.payload && msgEvent.payload.kids) || [],
              statusChangeFired,
              keyStatusesSize,
              keyStatusesHas,
              keyStatusesGet,
              closedResolved,
              mediaKeysCleared,
              widevineErrName,
              emptyConfigErrName,
            };
            "#,
        )?;

        assert_eq!(res["keySystem"], "org.w3.clearkey");
        assert!(
            res["cfgInitDataTypes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v == "keyids")),
            "expected negotiated configuration initDataTypes to include 'keyids', got {res}"
        );
        assert!(
            res["cfgSessionTypes"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v == "temporary")),
            "expected negotiated configuration sessionTypes to include 'temporary', got {res}"
        );
        assert_eq!(res["mediaKeysAttached"], true);
        assert_eq!(res["sessionIdNonEmpty"], true);
        assert_eq!(res["messageType"], "license-request");
        assert_eq!(res["messagePayloadType"], "temporary");
        assert!(
            res["messagePayloadKids"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v == "AAECAwQFBgcICQoLDA0ODw")),
            "expected ClearKey license-request JSON to carry requested KID, got {res}"
        );
        assert_eq!(res["statusChangeFired"], true);
        assert_eq!(res["keyStatusesSize"], 1);
        assert_eq!(res["keyStatusesHas"], true);
        assert_eq!(res["keyStatusesGet"], "usable");
        assert_eq!(res["closedResolved"], true);
        assert_eq!(res["mediaKeysCleared"], true);

        assert_eq!(
            res["widevineErrName"], "NotSupportedError",
            "com.widevine.alpha MUST honestly reject with NotSupportedError (never spoof Widevine)"
        );
        assert_eq!(
            res["emptyConfigErrName"], "TypeError",
            "empty supportedConfigurations must reject with TypeError per W3C EME"
        );

        Ok(())
    });

    suite.finish();
}
