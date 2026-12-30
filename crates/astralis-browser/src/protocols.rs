//! Custom Servo [`ProtocolHandler`] implementations and JS bridges for Astralis.
//!
//! Registers:
//! - `astralis://` (`newtab`, `about`, `settings`, `passwords`, `extensions`, `themes`,
//!   `security`, `incognito`, `blocked`) dynamically themed via [`ThemeManager::to_css_variables`].
//! - `chrome-extension://`, `moz-extension://`, and `astralis-extension://` serving package files
//!   from [`ExtensionRegistry::resolve_extension_resource`] with MIME types, CSP headers, and
//!   `web_accessible_resources` origin checks.
//! - `astralis-rpc://` fetchable JSON RPC bridge backing extension `chrome.*` APIs and WebAuthn
//!   passkey operations (`navigator.credentials.create` / `get`) with origin & permission validation.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use astralis_security::{PermissionDecision, PermissionKind, is_secure_context_url};
use astralis_vault::{
    AssertPasskeyRequest, CreatePasskeyRequest, PasskeyAlgorithm, validate_origin_for_rp_id,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use http::header::{self, HeaderName, HeaderValue};
use http::StatusCode;
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{Value, json};
use servo::protocol_handler::{
    DoneChannel, FetchContext, HttpStatus, ProtocolHandler, ProtocolRegistry, Request,
    ResourceFetchTiming, Response, ResponseBody,
};
use servo::{UserScript, WebViewId};
use url::Url;

use crate::profile::BrowserProfile;

/// Custom HTTP request header carrying base64url-encoded JSON RPC payloads.
pub const RPC_PAYLOAD_HEADER: &str = "x-astralis-rpc-payload";

/// Captured page HTML source stored temporarily for `astralis://source?id=<id>` tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewSourceDocument {
    pub url: String,
    pub html: String,
}

/// Structured content block extracted for `astralis://reader?id=<id>` Reading Mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReaderBlock {
    Heading { level: u8, text: String },
    Paragraph(String),
    Blockquote(String),
    Code(String),
    List { ordered: bool, items: Vec<String> },
    Image { src: String, alt: String },
}

/// Extracted article content stored temporarily for `astralis://reader?id=<id>` tabs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaderDocument {
    pub url: String,
    pub title: String,
    pub byline: Option<String>,
    pub site_name: Option<String>,
    pub reading_time_min: u32,
    pub blocks: Vec<ReaderBlock>,
}

const MAX_VIEW_SOURCE_DOCS: usize = 24;
const MAX_READER_DOCS: usize = 24;

/// Shared runtime context consulted by custom protocol handlers on Servo's networking threads.
#[derive(Default)]
pub struct RpcContext {
    private_webviews: RwLock<HashSet<WebViewId>>,
    view_sources: RwLock<Vec<(String, ViewSourceDocument)>>,
    reader_docs: RwLock<Vec<(String, ReaderDocument)>>,
    graphics_accel: RwLock<crate::drm::GraphicsAccelStatus>,
}

impl RpcContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_graphics_accel(&self, status: crate::drm::GraphicsAccelStatus) {
        *self.graphics_accel.write() = status;
    }

    pub fn graphics_accel(&self) -> crate::drm::GraphicsAccelStatus {
        self.graphics_accel.read().clone()
    }

    pub fn register_private_webview(&self, id: WebViewId) {
        self.private_webviews.write().insert(id);
    }

    pub fn unregister_private_webview(&self, id: WebViewId) {
        self.private_webviews.write().remove(&id);
    }

    pub fn is_webview_private(&self, id: Option<WebViewId>) -> bool {
        id.is_some_and(|wv| self.private_webviews.read().contains(&wv))
    }

    /// Stores captured HTML source for View Source (`Ctrl/Cmd+U`) and returns its lookup ID.
    pub fn store_view_source(&self, url: String, html: String) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut guard = self.view_sources.write();
        guard.push((id.clone(), ViewSourceDocument { url, html }));
        if guard.len() > MAX_VIEW_SOURCE_DOCS {
            let drain = guard.len() - MAX_VIEW_SOURCE_DOCS;
            guard.drain(0..drain);
        }
        id
    }

    /// Retrieves a stored View Source document by ID.
    pub fn get_view_source(&self, id: &str) -> Option<ViewSourceDocument> {
        self.view_sources
            .read()
            .iter()
            .rev()
            .find(|(doc_id, _)| doc_id == id)
            .map(|(_, doc)| doc.clone())
    }

    /// Stores a sanitized article snapshot for Reading Mode (`Alt+Shift+R`) and returns its lookup ID.
    pub fn store_reader_document(&self, doc: ReaderDocument) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut guard = self.reader_docs.write();
        guard.push((id.clone(), doc));
        if guard.len() > MAX_READER_DOCS {
            let drain = guard.len() - MAX_READER_DOCS;
            guard.drain(0..drain);
        }
        id
    }

    /// Retrieves a stored Reading Mode document by ID.
    pub fn get_reader_document(&self, id: &str) -> Option<ReaderDocument> {
        self.reader_docs
            .read()
            .iter()
            .rev()
            .find(|(doc_id, _)| doc_id == id)
            .map(|(_, doc)| doc.clone())
    }
}

/// Builds a Servo [`ProtocolRegistry`] containing all custom Astralis schemes.
pub fn build_protocol_registry(
    profile: Arc<BrowserProfile>,
    rpc_ctx: Arc<RpcContext>,
) -> ProtocolRegistry {
    let mut registry = ProtocolRegistry::default();

    let _ = registry.register(
        "astralis",
        AstralisProtocolHandler {
            profile: Arc::clone(&profile),
            rpc_ctx: Arc::clone(&rpc_ctx),
        },
    );

    for scheme in ["chrome-extension", "moz-extension", "astralis-extension"] {
        let _ = registry.register(
            scheme,
            ExtensionProtocolHandler {
                scheme: scheme.to_string(),
                profile: Arc::clone(&profile),
                rpc_ctx: Arc::clone(&rpc_ctx),
            },
        );
    }

    let _ = registry.register(
        "astralis-rpc",
        AstralisRpcProtocolHandler { profile, rpc_ctx },
    );

    registry
}

/// Protocol handler for `astralis://` built-in browser pages.
struct AstralisProtocolHandler {
    profile: Arc<BrowserProfile>,
    rpc_ctx: Arc<RpcContext>,
}

impl ProtocolHandler for AstralisProtocolHandler {
    fn is_fetchable(&self) -> bool {
        true
    }

    fn is_secure(&self) -> bool {
        true
    }

    fn load<'a>(
        &'a self,
        request: &'a mut Request,
        _done_chan: &mut DoneChannel,
        _context: &FetchContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send + 'a>> {
        let url = request.current_url();
        let page = extract_internal_page_name(url.as_url());
        let is_incognito = self.profile.is_incognito
            || self.rpc_ctx.is_webview_private(request.target_webview_id)
            || page.eq_ignore_ascii_case("incognito");

        let html = render_internal_page_with_ctx(
            &self.profile,
            Some(&self.rpc_ctx),
            &page,
            url.as_url().query(),
            is_incognito,
        );
        let mut response = Response::new(url, ResourceFetchTiming::new(request.timing_type()));
        response.status = HttpStatus::from(StatusCode::OK);
        response.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        response.headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        let csp = if page == "reader" {
            "default-src 'self' astralis: astralis-rpc:; img-src 'self' astralis: https: http: data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
        } else {
            "default-src 'self' astralis: astralis-rpc:; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
        };
        response.headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(csp),
        );
        *response.body.lock() = ResponseBody::Done(html.into_bytes());
        Box::pin(std::future::ready(response))
    }
}

/// Protocol handler for `chrome-extension://`, `moz-extension://`, and `astralis-extension://`.
struct ExtensionProtocolHandler {
    scheme: String,
    profile: Arc<BrowserProfile>,
    rpc_ctx: Arc<RpcContext>,
}

impl ProtocolHandler for ExtensionProtocolHandler {
    fn is_fetchable(&self) -> bool {
        true
    }

    fn is_secure(&self) -> bool {
        true
    }

    fn load<'a>(
        &'a self,
        request: &'a mut Request,
        _done_chan: &mut DoneChannel,
        _context: &FetchContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send + 'a>> {
        let servo_url = request.current_url();
        let parsed = servo_url.as_url().clone();
        let timing = ResourceFetchTiming::new(request.timing_type());

        let Some(ext_id) = parsed.host_str().map(str::to_string) else {
            return Box::pin(std::future::ready(text_error_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                "Missing extension ID in extension URL",
            )));
        };

        let path = parsed.path().trim_start_matches('/');

        // Support direct shim fallback POST/GET to `<scheme>://<ext_id>/__astralis_api__`.
        if path == "__astralis_api__" {
            let is_incognito = self.profile.is_incognito
                || self.rpc_ctx.is_webview_private(request.target_webview_id);
            let resp = handle_extension_rpc_request(
                &self.profile,
                request,
                Some(&ext_id),
                is_incognito,
            );
            return Box::pin(std::future::ready(resp));
        }

        // Determine requester origin for `web_accessible_resources` validation.
        let requester_origin = extract_requester_origin(request);

        // `astralis-extensions` accepts `chrome-extension` and `astralis-extension`;
        // map `moz-extension` through `chrome-extension` so Firefox-style URLs work seamlessly.
        let resolver_scheme = if self.scheme.eq_ignore_ascii_case("moz-extension") {
            "chrome-extension"
        } else {
            self.scheme.as_str()
        };

        match self.profile.extensions.resolve_extension_resource(
            resolver_scheme,
            &ext_id,
            path,
            requester_origin.as_ref(),
        ) {
            Ok(resource) => {
                let mut response = Response::new(servo_url, timing);
                response.status = HttpStatus::from(StatusCode::OK);
                if let Ok(ct) = HeaderValue::from_str(&resource.mime_type) {
                    response.headers.insert(header::CONTENT_TYPE, ct);
                }
                if let Ok(csp) = HeaderValue::from_str(&resource.csp) {
                    response.headers.insert(header::CONTENT_SECURITY_POLICY, csp);
                }
                response.headers.insert(
                    header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("*"),
                );
                *response.body.lock() = ResponseBody::Done(resource.bytes);
                Box::pin(std::future::ready(response))
            }
            Err(err) => {
                let status = match err {
                    astralis_extensions::ExtensionError::NotFound(_)
                    | astralis_extensions::ExtensionError::ResourceNotFound(_) => {
                        StatusCode::NOT_FOUND
                    }
                    astralis_extensions::ExtensionError::AccessDenied(_)
                    | astralis_extensions::ExtensionError::IncognitoNotAllowed(_) => {
                        StatusCode::FORBIDDEN
                    }
                    _ => StatusCode::BAD_REQUEST,
                };
                Box::pin(std::future::ready(text_error_response(
                    servo_url,
                    timing,
                    status,
                    &err.to_string(),
                )))
            }
        }
    }
}

/// Protocol handler for `astralis-rpc://` handling internal extension APIs and WebAuthn passkeys.
struct AstralisRpcProtocolHandler {
    profile: Arc<BrowserProfile>,
    rpc_ctx: Arc<RpcContext>,
}

impl ProtocolHandler for AstralisRpcProtocolHandler {
    fn is_fetchable(&self) -> bool {
        true
    }

    fn is_secure(&self) -> bool {
        true
    }

    fn load<'a>(
        &'a self,
        request: &'a mut Request,
        _done_chan: &mut DoneChannel,
        _context: &FetchContext,
    ) -> Pin<Box<dyn Future<Output = Response> + Send + 'a>> {
        let servo_url = request.current_url();
        let parsed = servo_url.as_url().clone();
        let timing = ResourceFetchTiming::new(request.timing_type());

        // Handle CORS preflight transparently so custom header RPC calls succeed from pages/extensions.
        if request.method == http::Method::OPTIONS {
            let mut response = Response::new(servo_url, timing);
            response.status = HttpStatus::from(StatusCode::NO_CONTENT);
            insert_cors_headers(&mut response);
            *response.body.lock() = ResponseBody::Done(Vec::new());
            return Box::pin(std::future::ready(response));
        }

        let is_incognito = self.profile.is_incognito
            || self.rpc_ctx.is_webview_private(request.target_webview_id);

        let route = format!(
            "{}{}",
            parsed.host_str().unwrap_or_default(),
            parsed.path().trim_end_matches('/')
        );

        let response = match route.as_str() {
            "health" => json_response(
                servo_url,
                timing,
                StatusCode::OK,
                &json!({
                    "ok": true,
                    "browser": "Astralis",
                    "version": crate::VERSION,
                    "incognito": is_incognito,
                }),
            ),
            "extension/api" => {
                handle_extension_rpc_request(&self.profile, request, None, is_incognito)
            }
            "webauthn/create" => {
                handle_webauthn_create(&self.profile, request, is_incognito)
            }
            "webauthn/get" => {
                handle_webauthn_get(&self.profile, request, is_incognito)
            }
            _ => json_response(
                servo_url,
                timing,
                StatusCode::NOT_FOUND,
                &json!({ "ok": false, "error": format!("unknown RPC endpoint '{route}'") }),
            ),
        };

        Box::pin(std::future::ready(response))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtensionRpcPayload {
    extension_id: String,
    method: String,
    #[serde(default)]
    params: Value,
}

fn handle_extension_rpc_request(
    profile: &BrowserProfile,
    request: &Request,
    forced_ext_id: Option<&str>,
    is_incognito: bool,
) -> Response {
    let servo_url = request.current_url();
    let timing = ResourceFetchTiming::new(request.timing_type());

    let Some(payload_val) = extract_rpc_json_payload(request) else {
        return json_response(
            servo_url,
            timing,
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "missing or invalid RPC payload" }),
        );
    };

    let parsed: ExtensionRpcPayload = match serde_json::from_value(payload_val) {
        Ok(p) => p,
        Err(err) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": format!("invalid extension RPC payload: {err}") }),
            );
        }
    };

    let ext_id = forced_ext_id.unwrap_or(&parsed.extension_id);
    if let Some(forced) = forced_ext_id
        && !parsed.extension_id.is_empty()
        && parsed.extension_id != forced
    {
        return json_response(
            servo_url,
            timing,
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "extension ID mismatch with request origin" }),
        );
    }

    // If the request carries an explicit extension origin header, verify it matches `ext_id`.
    if let Some(origin) = extract_requester_origin(request)
        && matches!(
            origin.scheme(),
            "chrome-extension" | "moz-extension" | "astralis-extension"
        )
        && origin.host_str() != Some(ext_id)
    {
        return json_response(
            servo_url,
            timing,
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": "origin mismatch for extension API call" }),
        );
    }

    match profile
        .extensions
        .handle_api_call(ext_id, &parsed.method, parsed.params, is_incognito)
    {
        Ok(result) => json_response(
            servo_url,
            timing,
            StatusCode::OK,
            &json!({ "ok": true, "result": result }),
        ),
        Err(err) => json_response(
            servo_url,
            timing,
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": err.to_string() }),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebAuthnCreatePayload {
    rp_id: String,
    #[serde(default)]
    rp_name: String,
    origin: String,
    user_id_b64url: String,
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    challenge_b64url: String,
    #[serde(default)]
    pub_key_cred_params: Vec<i64>,
    #[serde(default = "default_true")]
    discoverable: bool,
    #[serde(default)]
    cross_origin: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebAuthnGetPayload {
    rp_id: String,
    origin: String,
    challenge_b64url: String,
    #[serde(default)]
    allow_credentials: Vec<String>,
    #[serde(default)]
    cross_origin: bool,
}

fn default_true() -> bool {
    true
}

fn handle_webauthn_create(
    profile: &BrowserProfile,
    request: &Request,
    is_incognito: bool,
) -> Response {
    let servo_url = request.current_url();
    let timing = ResourceFetchTiming::new(request.timing_type());

    let Some(payload_val) = extract_rpc_json_payload(request) else {
        return json_response(
            servo_url,
            timing,
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "missing WebAuthn create payload" }),
        );
    };
    let input: WebAuthnCreatePayload = match serde_json::from_value(payload_val) {
        Ok(v) => v,
        Err(err) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": format!("invalid WebAuthn create payload: {err}") }),
            );
        }
    };

    // Enforce origin authenticity against request headers if present + Secure Context + RP ID match.
    let origin_url = match validate_webauthn_origin(profile, request, &input.origin, &input.rp_id, is_incognito) {
        Ok(u) => u,
        Err(err_msg) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::FORBIDDEN,
                &json!({ "ok": false, "error": err_msg }),
            );
        }
    };

    let challenge = match decode_b64url_flexible(&input.challenge_b64url) {
        Ok(bytes) => bytes,
        Err(err) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": format!("invalid challenge encoding: {err}") }),
            );
        }
    };
    let user_id = match decode_b64url_flexible(&input.user_id_b64url) {
        Ok(bytes) => bytes,
        Err(err) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": format!("invalid user.id encoding: {err}") }),
            );
        }
    };

    // Pick first supported COSE algorithm requested by RP, defaulting to ES256 (-7).
    let algorithm = input
        .pub_key_cred_params
        .iter()
        .find_map(|&alg| PasskeyAlgorithm::from_cose_alg_id(alg))
        .unwrap_or(PasskeyAlgorithm::Es256);

    let req = CreatePasskeyRequest {
        rp_id: input.rp_id,
        rp_name: if input.rp_name.is_empty() {
            origin_url.host_str().unwrap_or("localhost").to_string()
        } else {
            input.rp_name
        },
        origin: input.origin,
        user_id,
        user_name: input.user_name.clone(),
        user_display_name: if input.user_display_name.is_empty() {
            input.user_name
        } else {
            input.user_display_name
        },
        challenge,
        algorithm,
        discoverable: input.discoverable,
        backup_eligible: !is_incognito,
        cross_origin: input.cross_origin,
    };

    let created = {
        let mut vault = profile.vault.write();
        vault.create_passkey(req)
    };

    match created {
        Ok((_entry, resp)) => {
            if !is_incognito {
                let _ = profile.save_vault();
            }
            json_response(
                servo_url,
                timing,
                StatusCode::OK,
                &json!({ "ok": true, "credential": resp }),
            )
        }
        Err(err) => json_response(
            servo_url,
            timing,
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": err.to_string() }),
        ),
    }
}

fn handle_webauthn_get(
    profile: &BrowserProfile,
    request: &Request,
    is_incognito: bool,
) -> Response {
    let servo_url = request.current_url();
    let timing = ResourceFetchTiming::new(request.timing_type());

    let Some(payload_val) = extract_rpc_json_payload(request) else {
        return json_response(
            servo_url,
            timing,
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": "missing WebAuthn get payload" }),
        );
    };
    let input: WebAuthnGetPayload = match serde_json::from_value(payload_val) {
        Ok(v) => v,
        Err(err) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": format!("invalid WebAuthn get payload: {err}") }),
            );
        }
    };

    if let Err(err_msg) =
        validate_webauthn_origin(profile, request, &input.origin, &input.rp_id, is_incognito)
    {
        return json_response(
            servo_url,
            timing,
            StatusCode::FORBIDDEN,
            &json!({ "ok": false, "error": err_msg }),
        );
    }

    let challenge = match decode_b64url_flexible(&input.challenge_b64url) {
        Ok(bytes) => bytes,
        Err(err) => {
            return json_response(
                servo_url,
                timing,
                StatusCode::BAD_REQUEST,
                &json!({ "ok": false, "error": format!("invalid challenge encoding: {err}") }),
            );
        }
    };

    // Select matching credential ID from allowCredentials or discoverable passkeys for rp_id.
    let selected_cred_id = {
        let vault = profile.vault.read();
        let candidates = vault.find_passkeys_for_rp(&input.rp_id);
        if input.allow_credentials.is_empty() {
            candidates
                .into_iter()
                .find(|p| p.discoverable)
                .map(|p| p.credential_id_b64.clone())
        } else {
            candidates
                .into_iter()
                .find(|p| {
                    input.allow_credentials.iter().any(|allowed| {
                        allowed == &p.credential_id_b64
                            || normalize_b64_to_b64url(allowed)
                                == normalize_b64_to_b64url(&p.credential_id_b64)
                    })
                })
                .map(|p| p.credential_id_b64.clone())
        }
    };

    let Some(cred_id) = selected_cred_id else {
        return json_response(
            servo_url,
            timing,
            StatusCode::NOT_FOUND,
            &json!({ "ok": false, "error": format!("no matching passkey found for rpId '{}'", input.rp_id) }),
        );
    };

    let req = AssertPasskeyRequest {
        rp_id: input.rp_id,
        origin: input.origin,
        challenge,
        cross_origin: input.cross_origin,
    };

    let assertion = {
        let mut vault = profile.vault.write();
        vault.assert_passkey(&cred_id, req)
    };

    match assertion {
        Ok(resp) => {
            if !is_incognito {
                let _ = profile.save_vault();
            }
            json_response(
                servo_url,
                timing,
                StatusCode::OK,
                &json!({ "ok": true, "assertion": resp }),
            )
        }
        Err(err) => json_response(
            servo_url,
            timing,
            StatusCode::BAD_REQUEST,
            &json!({ "ok": false, "error": err.to_string() }),
        ),
    }
}

fn validate_webauthn_origin(
    profile: &BrowserProfile,
    request: &Request,
    claimed_origin: &str,
    rp_id: &str,
    is_incognito: bool,
) -> std::result::Result<Url, String> {
    let origin_url = Url::parse(claimed_origin)
        .map_err(|e| format!("invalid origin '{claimed_origin}': {e}"))?;

    // If the browser provided an Origin/Referer header on the fetch request, ensure it matches.
    if let Some(header_origin) = extract_requester_origin(request)
        && header_origin.origin() != origin_url.origin()
    {
        return Err(format!(
            "origin mismatch: header '{}' does not match claimed '{}'",
            header_origin.origin().ascii_serialization(),
            origin_url.origin().ascii_serialization()
        ));
    }

    if !is_secure_context_url(&origin_url) {
        return Err("WebAuthn requires a Secure Context (HTTPS or localhost)".to_string());
    }

    validate_origin_for_rp_id(claimed_origin, rp_id).map_err(|e| e.to_string())?;

    if profile
        .permissions
        .check_url_permission(&origin_url, PermissionKind::Passkeys, is_incognito)
        == PermissionDecision::Deny
    {
        return Err("Passkey access is denied for this origin".to_string());
    }

    Ok(origin_url)
}

fn extract_requester_origin(request: &Request) -> Option<Url> {
    if let Some(val) = request.headers.get(header::ORIGIN)
        && let Ok(s) = val.to_str()
        && let Ok(url) = Url::parse(s)
    {
        return Some(url);
    }
    if let Some(val) = request.headers.get(header::REFERER)
        && let Ok(s) = val.to_str()
        && let Ok(url) = Url::parse(s)
    {
        return Some(url);
    }
    None
}

fn extract_rpc_json_payload(request: &Request) -> Option<Value> {
    // 1. Check `X-Astralis-Rpc-Payload` header (base64url JSON or raw JSON).
    if let Some(hdr) = request
        .headers
        .get(HeaderName::from_static(RPC_PAYLOAD_HEADER))
        && let Ok(raw) = hdr.to_str()
    {
        if let Ok(decoded) = decode_b64url_flexible(raw)
            && let Ok(val) = serde_json::from_slice::<Value>(&decoded)
        {
            return Some(val);
        }
        if let Ok(val) = serde_json::from_str::<Value>(raw) {
            return Some(val);
        }
    }

    // 2. Check `?payload=<base64url-json>` query parameter.
    let url = request.current_url();
    for (k, v) in url.as_url().query_pairs() {
        if k == "payload" {
            if let Ok(decoded) = decode_b64url_flexible(&v)
                && let Ok(val) = serde_json::from_slice::<Value>(&decoded)
            {
                return Some(val);
            }
            if let Ok(val) = serde_json::from_str::<Value>(&v) {
                return Some(val);
            }
        }
    }
    None
}

fn decode_b64url_flexible(input: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
}

fn normalize_b64_to_b64url(input: &str) -> String {
    decode_b64url_flexible(input)
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .unwrap_or_else(|_| input.to_string())
}

fn insert_cors_headers(response: &mut Response) {
    response.headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response.headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    response.headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, X-Astralis-Rpc-Payload"),
    );
}

fn json_response(
    url: servo::ServoUrl,
    timing: ResourceFetchTiming,
    status: StatusCode,
    payload: &Value,
) -> Response {
    let mut response = Response::new(url, timing);
    response.status = HttpStatus::from(status);
    response.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    insert_cors_headers(&mut response);
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    *response.body.lock() = ResponseBody::Done(body);
    response
}

fn text_error_response(
    url: servo::ServoUrl,
    timing: ResourceFetchTiming,
    status: StatusCode,
    message: &str,
) -> Response {
    let mut response = Response::new(url, timing);
    response.status = HttpStatus::from(status);
    response.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    *response.body.lock() = ResponseBody::Done(message.as_bytes().to_vec());
    response
}

/// Extracts the canonical internal page slug from `astralis://newtab` or `astralis:newtab`.
pub fn extract_internal_page_name(url: &Url) -> String {
    if let Some(host) = url.host_str()
        && !host.is_empty()
    {
        return host.to_ascii_lowercase();
    }
    let path = url.path().trim_matches('/');
    if path.is_empty() {
        "newtab".to_string()
    } else {
        path.to_ascii_lowercase()
    }
}

/// Generates HTML for `astralis://` internal pages, styled dynamically with active theme CSS variables.
pub fn render_internal_page(
    profile: &BrowserProfile,
    page: &str,
    query: Option<&str>,
    is_incognito: bool,
) -> String {
    render_internal_page_with_ctx(profile, None, page, query, is_incognito)
}

/// Generates HTML for `astralis://` internal pages with optional [`RpcContext`] (used by `astralis://source`).
pub fn render_internal_page_with_ctx(
    profile: &BrowserProfile,
    rpc_ctx: Option<&RpcContext>,
    page: &str,
    query: Option<&str>,
    is_incognito: bool,
) -> String {
    let css_vars = profile.themes.read().to_css_variables(is_incognito);
    let active_theme_name = profile.themes.read().active_theme().name.clone();
    let version = crate::VERSION;

    let (title, body_html) = match page {
        "about" => {
            let cache_stats = profile.cache.stats();
            let vault_pw_count = profile.vault.read().passwords().len();
            let vault_pk_count = profile.vault.read().passkeys().len();
            let ext_count = profile.extensions.list_extensions().len();
            (
                "About Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <span class="pill">Servo Engine · Rust</span>
  <h1>Astralis Browser <span class="muted">v{version}</span></h1>
  <p>A lightweight, secure, themeable web browser powered by Servo with end-to-end encrypted storage, built-in FIDO2 passkeys, and Manifest v2/v3 extensions.</p>
</section>
<section class="grid">
  <div class="card"><h3>Profile &amp; Keyring</h3><p>Profile: <code>{}</code><br>Keyring: <code>{}</code><br>Mode: <strong>{}</strong></p></div>
  <div class="card"><h3>Active Theme</h3><p><strong>{}</strong><br>Custom directory: <code>{}</code></p></div>
  <div class="card"><h3>Encrypted Vault</h3><p>{} passwords · {} passkeys<br>Format: <code>.avault</code> v1 (Argon2id + XChaCha20-Poly1305)</p></div>
  <div class="card"><h3>Security &amp; Extensions</h3><p>HTTPS Policy: <code>{:?}</code><br>Trackers blocked: <strong>{}</strong><br>Installed extensions: <strong>{}</strong><br>Encrypted cache: {} entries ({} B)</p></div>
</section>"#,
                    escape_html(&profile.profile_name),
                    escape_html(&profile.keyring_backend),
                    if is_incognito { "Incognito (Ephemeral)" } else { "Persistent Encrypted" },
                    escape_html(&active_theme_name),
                    escape_html(&profile.config_dir.join("themes").display().to_string()),
                    vault_pw_count,
                    vault_pk_count,
                    profile.https_policy.mode(),
                    profile.content_blocker.blocked_count(),
                    ext_count,
                    cache_stats.entry_count,
                    cache_stats.total_encrypted_bytes,
                ),
            )
        }
        "bookmarks" => {
            let bookmarks = profile.list_bookmarks();
            let folders = profile.list_bookmark_folders();
            let mut folder_pills = String::from(
                r#"<button class="filter-pill active" data-folder="__all__" type="button">All</button>"#,
            );
            for folder in &folders {
                folder_pills.push_str(&format!(
                    r#"<button class="filter-pill" data-folder="{}" type="button">{}</button>"#,
                    escape_html(folder),
                    escape_html(folder),
                ));
            }

            let mut groups_html = String::new();
            for folder in &folders {
                let items: Vec<_> = bookmarks
                    .iter()
                    .filter(|b| {
                        let f = if b.folder.trim().is_empty() {
                            crate::profile::DEFAULT_BOOKMARK_FOLDER
                        } else {
                            b.folder.trim()
                        };
                        f == folder
                    })
                    .collect();
                if items.is_empty() {
                    continue;
                }
                let mut rows = String::new();
                for bm in &items {
                    let pin_badge = if bm.pinned {
                        r#" <span class="badge">★ Bar</span>"#
                    } else {
                        ""
                    };
                    let date_str = format_unix_utc_date(bm.created_at_unix);
                    rows.push_str(&format!(
                        r#"<tr class="bm-row" data-folder="{}" data-search="{}">
  <td><a href="{}"><strong>{}</strong></a>{pin_badge}</td>
  <td class="muted"><code>{}</code></td>
  <td class="muted" style="white-space:nowrap">{}</td>
</tr>"#,
                        escape_html(folder),
                        escape_html(&format!("{} {} {}", bm.title, bm.url, folder).to_ascii_lowercase()),
                        escape_html(&bm.url),
                        escape_html(&bm.title),
                        escape_html(&bm.url),
                        escape_html(&date_str),
                    ));
                }
                groups_html.push_str(&format!(
                    r#"<div class="card bm-group" data-folder="{}" style="margin-bottom:16px">
  <div class="row"><h3>📁 {}</h3><span class="muted">{} bookmark(s)</span></div>
  <table><thead><tr><th>Title</th><th>URL</th><th>Added</th></tr></thead><tbody>{}</tbody></table>
</div>"#,
                    escape_html(folder),
                    escape_html(folder),
                    items.len(),
                    rows,
                ));
            }

            if groups_html.is_empty() {
                groups_html.push_str(
                    r#"<div class="card"><p class="muted">No bookmarks saved yet. Press <kbd>Ctrl+D</kbd> (or click the ☆ star in the address bar) to bookmark any page, or open the Bookmarks drawer (<kbd>Ctrl+Shift+O</kbd>) to import Netscape HTML bookmarks.</p></div>"#,
                );
            }

            (
                "Bookmarks — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <span class="pill">Encrypted Bookmarks · {} saved</span>
  <h1>Bookmarks</h1>
  <p>Stored encrypted in your Astralis profile. Toggle the Bookmarks Bar with <kbd>Ctrl+Shift+B</kbd> or manage folders in the Bookmarks side drawer.</p>
</section>
<div class="controls">
  <input id="bm-search" class="search-input" type="search" placeholder="Search bookmarks by title, URL, or folder…">
  <div class="pill-row">{folder_pills}</div>
</div>
<div id="bm-groups">{groups_html}</div>
<script>
(function() {{
  var search = document.getElementById('bm-search');
  var pills = Array.prototype.slice.call(document.querySelectorAll('.filter-pill'));
  var activeFolder = '__all__';
  function applyFilter() {{
    var q = (search && search.value || '').trim().toLowerCase();
    var groups = document.querySelectorAll('.bm-group');
    for (var i = 0; i < groups.length; i++) {{
      var g = groups[i];
      var gFolder = g.getAttribute('data-folder') || '';
      var folderOk = activeFolder === '__all__' || gFolder === activeFolder;
      var rows = g.querySelectorAll('.bm-row');
      var visibleInGroup = 0;
      for (var j = 0; j < rows.length; j++) {{
        var r = rows[j];
        var hay = r.getAttribute('data-search') || '';
        var show = folderOk && (!q || hay.indexOf(q) !== -1);
        r.style.display = show ? '' : 'none';
        if (show) visibleInGroup++;
      }}
      g.style.display = (folderOk && visibleInGroup > 0) ? '' : 'none';
    }}
  }}
  if (search) search.addEventListener('input', applyFilter);
  for (var k = 0; k < pills.length; k++) {{
    pills[k].addEventListener('click', function() {{
      activeFolder = this.getAttribute('data-folder') || '__all__';
      for (var m = 0; m < pills.length; m++) pills[m].classList.remove('active');
      this.classList.add('active');
      applyFilter();
    }});
  }}
}})();
</script>"#,
                    bookmarks.len(),
                ),
            )
        }
        "history" => {
            let mut entries = profile.list_history();
            entries.reverse(); // Newest first.

            let mut by_day: Vec<(String, Vec<crate::profile::HistoryEntry>)> = Vec::new();
            for entry in entries.iter().take(500) {
                let day = format_unix_utc_date(entry.visited_at_unix);
                if let Some((last_day, bucket)) = by_day.last_mut()
                    && *last_day == day
                {
                    bucket.push(entry.clone());
                } else {
                    by_day.push((day, vec![entry.clone()]));
                }
            }

            let mut sections_html = String::new();
            for (day, bucket) in &by_day {
                let mut rows = String::new();
                for item in bucket {
                    let time_str = format_unix_utc_time(item.visited_at_unix);
                    rows.push_str(&format!(
                        r#"<tr class="hist-row" data-search="{}">
  <td class="muted" style="white-space:nowrap"><code>{}</code></td>
  <td><a href="{}"><strong>{}</strong></a></td>
  <td class="muted"><code>{}</code></td>
</tr>"#,
                        escape_html(&format!("{} {}", item.title, item.url).to_ascii_lowercase()),
                        escape_html(&time_str),
                        escape_html(&item.url),
                        escape_html(&item.title),
                        escape_html(&item.url),
                    ));
                }
                sections_html.push_str(&format!(
                    r#"<div class="card hist-group" style="margin-bottom:16px">
  <div class="row"><h3>🗓 {}</h3><span class="muted">{} visit(s)</span></div>
  <table><thead><tr><th>UTC Time</th><th>Page</th><th>URL</th></tr></thead><tbody>{}</tbody></table>
</div>"#,
                    escape_html(day),
                    bucket.len(),
                    rows,
                ));
            }

            if sections_html.is_empty() {
                sections_html.push_str(
                    r#"<div class="card"><p class="muted">No browsing history recorded yet (private/incognito sessions never record history).</p></div>"#,
                );
            }

            (
                "History — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <span class="pill">Encrypted History · {} visits</span>
  <h1>Browsing History</h1>
  <p>Encrypted locally inside your Astralis profile. Open the History drawer (<kbd>Ctrl+H</kbd>) to remove individual items or clear history.</p>
</section>
<div class="controls">
  <input id="hist-search" class="search-input" type="search" placeholder="Search history by title or URL…">
</div>
<div id="hist-groups">{sections_html}</div>
<script>
(function() {{
  var search = document.getElementById('hist-search');
  function applyFilter() {{
    var q = (search && search.value || '').trim().toLowerCase();
    var groups = document.querySelectorAll('.hist-group');
    for (var i = 0; i < groups.length; i++) {{
      var g = groups[i];
      var rows = g.querySelectorAll('.hist-row');
      var visible = 0;
      for (var j = 0; j < rows.length; j++) {{
        var r = rows[j];
        var hay = r.getAttribute('data-search') || '';
        var show = !q || hay.indexOf(q) !== -1;
        r.style.display = show ? '' : 'none';
        if (show) visible++;
      }}
      g.style.display = visible > 0 ? '' : 'none';
    }}
  }}
  if (search) search.addEventListener('input', applyFilter);
}})();
</script>"#,
                    entries.len(),
                ),
            )
        }
        "source" => {
            let mut doc_id = None;
            if let Some(q) = query {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k == "id" {
                        doc_id = Some(v.into_owned());
                    }
                }
            }
            let maybe_doc = doc_id
                .as_deref()
                .and_then(|id| rpc_ctx.and_then(|ctx| ctx.get_view_source(id)));

            match maybe_doc {
                Some(doc) => {
                    let line_count = doc.html.lines().count().max(1);
                    let mut rows = String::new();
                    for (idx, line) in doc.html.lines().enumerate() {
                        rows.push_str(&format!(
                            r#"<tr><td class="ln">{}</td><td class="src-code">{}</td></tr>"#,
                            idx + 1,
                            escape_html(line),
                        ));
                    }
                    (
                        format!("View Source: {}", doc.url),
                        format!(
                            r#"<section class="hero">
  <span class="pill">Page Source · {} lines · {} bytes</span>
  <h1>View Page Source</h1>
  <p class="muted">Source URL: <a href="{}"><code>{}</code></a></p>
</section>
<div class="card src-wrap">
  <table class="src-table"><tbody>{}</tbody></table>
</div>"#,
                            line_count,
                            doc.html.len(),
                            escape_html(&doc.url),
                            escape_html(&doc.url),
                            rows,
                        ),
                    )
                }
                None => (
                    "View Source — Astralis".to_string(),
                    r#"<section class="hero">
  <span class="pill">Page Source</span>
  <h1>Source Not Available</h1>
  <p>Press <kbd>Ctrl+U</kbd> on any loaded web page to inspect its live HTML source.</p>
</section>"#
                        .to_string(),
                ),
            }
        }
        "reader" => {
            let mut doc_id = None;
            if let Some(q) = query {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    if k == "id" {
                        doc_id = Some(v.into_owned());
                    }
                }
            }
            let maybe_doc = doc_id
                .as_deref()
                .and_then(|id| rpc_ctx.and_then(|ctx| ctx.get_reader_document(id)));

            match maybe_doc {
                Some(doc) => {
                    let mut blocks_html = String::new();
                    for block in &doc.blocks {
                        match block {
                            ReaderBlock::Heading { level, text } => {
                                let lvl = (*level).clamp(2, 6);
                                blocks_html.push_str(&format!(
                                    "<h{lvl}>{}</h{lvl}>\n",
                                    escape_html(text)
                                ));
                            }
                            ReaderBlock::Paragraph(text) => {
                                blocks_html.push_str(&format!("<p>{}</p>\n", escape_html(text)));
                            }
                            ReaderBlock::Blockquote(text) => {
                                blocks_html.push_str(&format!(
                                    "<blockquote>{}</blockquote>\n",
                                    escape_html(text)
                                ));
                            }
                            ReaderBlock::Code(text) => {
                                blocks_html.push_str(&format!(
                                    "<pre><code>{}</code></pre>\n",
                                    escape_html(text)
                                ));
                            }
                            ReaderBlock::List { ordered, items } => {
                                let tag = if *ordered { "ol" } else { "ul" };
                                blocks_html.push_str(&format!("<{tag}>\n"));
                                for item in items {
                                    blocks_html
                                        .push_str(&format!("<li>{}</li>\n", escape_html(item)));
                                }
                                blocks_html.push_str(&format!("</{tag}>\n"));
                            }
                            ReaderBlock::Image { src, alt } => {
                                if is_safe_reader_image_url(src) {
                                    let cap = if alt.trim().is_empty() {
                                        String::new()
                                    } else {
                                        format!(
                                            "<figcaption>{}</figcaption>",
                                            escape_html(alt.trim())
                                        )
                                    };
                                    blocks_html.push_str(&format!(
                                        r#"<figure class="reader-figure"><img src="{}" alt="{}" loading="lazy">{cap}</figure>"#,
                                        escape_html(src),
                                        escape_html(alt),
                                    ));
                                    blocks_html.push('\n');
                                }
                            }
                        }
                    }

                    if blocks_html.is_empty() {
                        blocks_html.push_str(
                            r#"<p class="muted">No readable article content could be extracted from this page.</p>"#,
                        );
                    }

                    let mut meta_parts = Vec::new();
                    if let Some(site) = doc.site_name.as_deref().filter(|s| !s.trim().is_empty()) {
                        meta_parts.push(escape_html(site.trim()));
                    }
                    if let Some(byline) = doc.byline.as_deref().filter(|s| !s.trim().is_empty()) {
                        meta_parts.push(format!("By {}", escape_html(byline.trim())));
                    }
                    let mins = doc.reading_time_min.max(1);
                    meta_parts.push(format!("{mins} min read"));
                    let meta_line = meta_parts.join(" · ");

                    let original_link_html = if is_safe_original_link_url(&doc.url) {
                        format!(
                            r#"<a class="reader-orig-link" href="{}">View Original</a>"#,
                            escape_html(&doc.url)
                        )
                    } else {
                        String::new()
                    };

                    let page_title = if doc.title.trim().is_empty() {
                        "Reading Mode — Astralis".to_string()
                    } else {
                        format!("{} — Reading Mode", doc.title.trim())
                    };

                    (
                        page_title,
                        format!(
                            r#"<div id="reader-root" class="reader-shell reader-font-serif reader-theme-auto">
  <header class="reader-toolbar" role="toolbar" aria-label="Reading mode controls">
    <div class="reader-ctrl-group">
      <button id="rd-dec" class="reader-btn" type="button" title="Decrease font size">A-</button>
      <span id="rd-size-label" class="reader-size-label">19px</span>
      <button id="rd-inc" class="reader-btn" type="button" title="Increase font size">A+</button>
    </div>
    <div class="reader-ctrl-group">
      <button class="reader-btn rd-font active" data-font="serif" type="button">Serif</button>
      <button class="reader-btn rd-font" data-font="sans" type="button">Sans</button>
      <button class="reader-btn rd-font" data-font="mono" type="button">Mono</button>
    </div>
    <div class="reader-ctrl-group">
      <button class="reader-btn rd-theme active" data-theme="auto" type="button">Auto</button>
      <button class="reader-btn rd-theme" data-theme="light" type="button">Light</button>
      <button class="reader-btn rd-theme" data-theme="sepia" type="button">Sepia</button>
      <button class="reader-btn rd-theme" data-theme="dark" type="button">Dark</button>
    </div>
    {original_link_html}
  </header>
  <article id="reader-article" class="reader-article">
    <h1 class="reader-title">{}</h1>
    <p class="reader-meta">{meta_line}</p>
    <div class="reader-content">
{blocks_html}
    </div>
  </article>
</div>
<script>
(function() {{
  var root = document.getElementById('reader-root');
  var article = document.getElementById('reader-article');
  var sizeLabel = document.getElementById('rd-size-label');
  var decBtn = document.getElementById('rd-dec');
  var incBtn = document.getElementById('rd-inc');
  if (!root || !article) return;
  var fontSize = 19;
  function applySize() {{
    article.style.fontSize = fontSize + 'px';
    if (sizeLabel) sizeLabel.textContent = fontSize + 'px';
  }}
  applySize();
  if (decBtn) decBtn.addEventListener('click', function() {{
    fontSize = Math.max(14, fontSize - 2);
    applySize();
  }});
  if (incBtn) incBtn.addEventListener('click', function() {{
    fontSize = Math.min(28, fontSize + 2);
    applySize();
  }});
  var fontBtns = document.querySelectorAll('.rd-font');
  for (var i = 0; i < fontBtns.length; i++) {{
    fontBtns[i].addEventListener('click', function() {{
      var f = this.getAttribute('data-font') || 'serif';
      root.classList.remove('reader-font-serif', 'reader-font-sans', 'reader-font-mono');
      root.classList.add('reader-font-' + f);
      for (var j = 0; j < fontBtns.length; j++) fontBtns[j].classList.remove('active');
      this.classList.add('active');
    }});
  }}
  var themeBtns = document.querySelectorAll('.rd-theme');
  for (var k = 0; k < themeBtns.length; k++) {{
    themeBtns[k].addEventListener('click', function() {{
      var t = this.getAttribute('data-theme') || 'auto';
      root.classList.remove('reader-theme-auto', 'reader-theme-light', 'reader-theme-sepia', 'reader-theme-dark');
      root.classList.add('reader-theme-' + t);
      document.body.classList.remove('reader-body-light', 'reader-body-sepia', 'reader-body-dark');
      if (t !== 'auto') document.body.classList.add('reader-body-' + t);
      for (var m = 0; m < themeBtns.length; m++) themeBtns[m].classList.remove('active');
      this.classList.add('active');
    }});
  }}
}})();
</script>"#,
                            escape_html(&doc.title),
                        ),
                    )
                }
                None => (
                    "Reading Mode — Astralis".to_string(),
                    r#"<section class="hero">
  <span class="pill">Reading Mode</span>
  <h1>Article Not Available</h1>
  <p>Press <kbd>Alt+Shift+R</kbd> or choose <strong>Open in reading mode</strong> from the right-click menu on any web page to open a distraction-free reader view.</p>
</section>"#
                        .to_string(),
                ),
            }
        }
        "incognito" => (
            "Private Browsing — Astralis".to_string(),
            r#"<section class="hero incognito-hero">
  <span class="pill">Private Session Active</span>
  <h1>You're browsing privately</h1>
  <p>Astralis isolates this tab in an ephemeral Servo browsing context. Cookies, localStorage, history, cache, and temporary data are encrypted in memory and automatically purged when all private tabs close.</p>
</section>
<section class="grid">
  <div class="card"><h3>Not Saved</h3><p>Browsing history, cookies, site storage, form inputs, and cached files never touch disk.</p></div>
  <div class="card"><h3>Isolated Extensions</h3><p>Extensions are disabled in private tabs by default unless explicitly opted in.</p></div>
  <div class="card"><h3>HTTPS-First Active</h3><p>Connections automatically upgrade to HTTPS and known trackers are blocked.</p></div>
</section>"#.to_string(),
        ),
        "settings" => {
            let cache_stats = profile.cache.stats();
            let drm_status = crate::drm::detect_drm_status(profile.widevine_cdm_path().as_deref());
            let graphics_accel = rpc_ctx.map(RpcContext::graphics_accel).unwrap_or_default();
            let gl_details = if !graphics_accel.gl_vendor.is_empty()
                || !graphics_accel.gl_version.is_empty()
            {
                format!(
                    r#"<br><span class="muted">Vendor: {} · OpenGL: {}</span>"#,
                    escape_html(&graphics_accel.gl_vendor),
                    escape_html(&graphics_accel.gl_version),
                )
            } else {
                String::new()
            };
            (
                "Settings — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <h1>Astralis Settings</h1>
  <p>Open the <code>⋮</code> browser menu (including <strong>Import from another browser…</strong>) or use keyboard shortcuts (<kbd>Ctrl+Shift+O</kbd> Bookmarks, <kbd>Ctrl+H</kbd> History, <kbd>Ctrl+Shift+P</kbd> Passwords, <kbd>Ctrl+Shift+E</kbd> Extensions, <kbd>Ctrl+,</kbd> System) or <kbd>F12</kbd> DevTools for live interactive controls.</p>
</section>
<section class="grid">
  <div class="card"><h3>Bookmarks &amp; History</h3><p>{} bookmarks · {} history visits.<br><a href="astralis://bookmarks">Bookmarks →</a> · <a href="astralis://history">History →</a><br><span class="muted">Use <code>⋮ → Import from another browser…</code> to import from Chrome, Edge, Brave, Firefox, or Safari.</span></p></div>
  <div class="card"><h3>Appearance</h3><p>Active theme: <strong>{}</strong><br><a href="astralis://themes">Browse installed themes →</a></p></div>
  <div class="card"><h3>Passwords &amp; Passkeys</h3><p>{} logins · {} passkeys stored.<br><a href="astralis://passwords">View vault summary →</a></p></div>
  <div class="card"><h3>Extensions (MV2 / MV3)</h3><p>{} installed extensions.<br><a href="astralis://extensions">Inspect extensions →</a></p></div>
  <div class="card"><h3>Security &amp; Storage</h3><p>HTTPS mode: <code>{:?}</code><br>Encrypted cache: {} entries ({} bytes)<br><a href="astralis://security">Security dashboard →</a></p></div>
  <div class="card"><h3>Graphics &amp; Hardware Acceleration</h3><p>Page rendering: <strong>{}</strong><br>GPU renderer: <code>{}</code>{gl_details}<br>Video acceleration: <strong>{}</strong></p></div>
  <div class="card"><h3>Media &amp; DRM</h3><p>Media backend: <code>{}</code><br>W3C EME ClearKey (<code>org.w3.clearkey</code>): <strong>{}</strong> · MSE: <strong>{}</strong><br>Widevine CDM (<code>com.widevine.alpha</code>): <strong>{}</strong><br><span class="muted">{}</span></p></div>
</section>"#,
                    profile.list_bookmarks().len(),
                    profile.list_history().len(),
                    escape_html(&active_theme_name),
                    profile.vault.read().passwords().len(),
                    profile.vault.read().passkeys().len(),
                    profile.extensions.list_extensions().len(),
                    profile.https_policy.mode(),
                    cache_stats.entry_count,
                    cache_stats.total_encrypted_bytes,
                    escape_html(graphics_accel.page_rendering_label()),
                    escape_html(&graphics_accel.gl_renderer),
                    escape_html(graphics_accel.video_accel_label()),
                    escape_html(drm_status.media_backend_label()),
                    if drm_status.eme_clearkey_enabled {
                        "Enabled"
                    } else {
                        "Disabled"
                    },
                    if drm_status.mse_supported {
                        "Supported"
                    } else {
                        "Not yet supported"
                    },
                    escape_html(drm_status.widevine_badge()),
                    escape_html(&drm_status.widevine_status),
                ),
            )
        }
        "passwords" => {
            let vault = profile.vault.read();
            let mut pw_rows = String::new();
            for p in vault.passwords() {
                pw_rows.push_str(&format!(
                    "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                    escape_html(&p.title),
                    escape_html(&p.origin),
                    escape_html(&p.username),
                ));
            }
            if pw_rows.is_empty() {
                pw_rows.push_str(
                    r#"<tr><td colspan="3" class="muted">No saved passwords yet. Open the Passwords drawer (Ctrl+Shift+P) or run <code>astralis --import-passwords &lt;file&gt;</code>.</td></tr>"#,
                );
            }
            let mut pk_rows = String::new();
            for pk in vault.passkeys() {
                pk_rows.push_str(&format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(&pk.rp_id),
                    escape_html(&pk.user_name),
                    pk.algorithm,
                    pk.sign_count,
                ));
            }
            if pk_rows.is_empty() {
                pk_rows.push_str(
                    r#"<tr><td colspan="4" class="muted">No saved passkeys yet. Websites using WebAuthn automatically connect to Astralis's built-in FIDO2 authenticator.</td></tr>"#,
                );
            }
            (
                "Passwords & Passkeys — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <h1>Passwords &amp; Passkeys</h1>
  <p>Encrypted at rest with Argon2id + XChaCha20-Poly1305 (<code>.avault</code> v1). Manage, autofill, or import credentials from the Passwords drawer.</p>
</section>
<div class="card">
  <h3>Saved Logins ({})</h3>
  <table><thead><tr><th>Title</th><th>Origin</th><th>Username</th></tr></thead><tbody>{}</tbody></table>
</div>
<div class="card" style="margin-top:16px">
  <h3>WebAuthn / FIDO2 Passkeys ({})</h3>
  <table><thead><tr><th>Relying Party</th><th>User</th><th>Algorithm</th><th>Sign Count</th></tr></thead><tbody>{}</tbody></table>
</div>"#,
                    vault.passwords().len(),
                    pw_rows,
                    vault.passkeys().len(),
                    pk_rows,
                ),
            )
        }
        "extensions" => {
            let list = profile.extensions.list_extensions();
            let mut rows = String::new();
            for ext in &list {
                rows.push_str(&format!(
                    "<tr><td><strong>{}</strong><br><span class=\"muted\"><code>{}</code></span></td><td><span class=\"pill\">MV{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(&ext.name),
                    escape_html(&ext.id),
                    ext.manifest_version.as_u32(),
                    escape_html(&ext.version),
                    if ext.enabled { "Enabled" } else { "Disabled" },
                    if ext.allow_in_incognito { "Allowed" } else { "Blocked" },
                ));
            }
            if rows.is_empty() {
                rows.push_str(
                    r#"<tr><td colspan="5" class="muted">No extensions installed. Load an unpacked directory, <code>.zip</code>, or <code>.crx</code> via the Extensions drawer or <code>--load-extension</code>.</td></tr>"#,
                );
            }
            (
                "Extensions — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <h1>Extensions (Manifest v2 &amp; v3)</h1>
  <p>Supports content scripts, <code>declarativeNetRequest</code>, MV2 <code>webRequest</code>, isolated storage, and <code>chrome.*</code> / <code>browser.*</code> APIs.</p>
</section>
<div class="card">
  <table><thead><tr><th>Extension</th><th>Manifest</th><th>Version</th><th>State</th><th>Incognito</th></tr></thead><tbody>{}</tbody></table>
</div>"#,
                    rows,
                ),
            )
        }
        "themes" => {
            let mgr = profile.themes.read();
            let active_id = mgr.active_id().to_string();
            let mut cards = String::new();
            for theme in mgr.list_themes() {
                let badge = if theme.id == active_id {
                    r#"<span class="pill">Active</span>"#
                } else {
                    ""
                };
                cards.push_str(&format!(
                    r#"<div class="card">
  <div class="row"><h3>{}</h3>{badge}</div>
  <p class="muted">ID: <code>{}</code> · {:?}</p>
  <div class="swatches">
    <span class="swatch" style="background:{}"></span>
    <span class="swatch" style="background:{}"></span>
    <span class="swatch" style="background:{}"></span>
    <span class="swatch" style="background:{}"></span>
  </div>
</div>"#,
                    escape_html(&theme.name),
                    escape_html(&theme.id),
                    theme.variant,
                    theme.palette.window_bg.to_css(),
                    theme.palette.toolbar_bg.to_css(),
                    theme.palette.accent.to_css(),
                    theme.palette.incognito_accent.to_css(),
                ));
            }
            (
                "Themes — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <h1>Themes</h1>
  <p>Place custom TOML or JSON themes in <code>{}</code> and switch live from the Themes drawer.</p>
</section>
<section class="grid">{}</section>"#,
                    escape_html(&profile.config_dir.join("themes").display().to_string()),
                    cards,
                ),
            )
        }
        "security" => {
            let stats = profile.cache.stats();
            (
                "Security & Privacy — Astralis".to_string(),
                format!(
                    r#"<section class="hero">
  <h1>Security &amp; Privacy</h1>
  <p>Every local cache entry, temporary file, cookie, and vault secret is AEAD-encrypted with XChaCha20-Poly1305.</p>
</section>
<section class="grid">
  <div class="card"><h3>HTTPS Protection</h3><p>Active mode: <strong>{:?}</strong><br>Persistent HTTP exceptions: {}</p></div>
  <div class="card"><h3>Content Blocker</h3><p>Status: <strong>{}</strong><br>Filter rules: {}<br>Requests blocked: <strong>{}</strong></p></div>
  <div class="card"><h3>Encrypted Storage</h3><p>Cache entries: {} ({} encrypted bytes)<br>Cookies stored: {}<br>Temp files: encrypted &amp; wiped on exit</p></div>
</section>"#,
                    profile.https_policy.mode(),
                    profile.https_policy.persistent_exceptions().len(),
                    if profile.content_blocker.is_enabled() { "Enabled" } else { "Paused" },
                    profile.content_blocker.rule_count(),
                    profile.content_blocker.blocked_count(),
                    stats.entry_count,
                    stats.total_encrypted_bytes,
                    profile.cookies.len(),
                ),
            )
        }
        "blocked" => {
            let mut blocked_url = String::from("(unknown URL)");
            let mut reason = String::from("Navigation blocked by Astralis security policy.");
            if let Some(q) = query {
                for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                    match k.as_ref() {
                        "url" => blocked_url = v.into_owned(),
                        "reason" => reason = v.into_owned(),
                        _ => {}
                    }
                }
            }
            (
                "Blocked Navigation — Astralis".to_string(),
                format!(
                    r#"<section class="hero danger-hero">
  <span class="pill danger-pill">Security Shield</span>
  <h1>Connection Blocked</h1>
  <p>{}</p>
  <p class="muted">Target URL: <code>{}</code></p>
  <p><a href="astralis://newtab">Return to New Tab</a> · <a href="astralis://security">Security Settings</a></p>
</section>"#,
                    escape_html(&reason),
                    escape_html(&blocked_url),
                ),
            )
        }
        _ => {
            // Default: clean Chrome-style `astralis://newtab` with centered wordmark,
            // pill search bar, and up to 5 most frequently visited webpages.
            let top_sites = profile.top_visited_sites(5);
            let shortcuts_html = if top_sites.is_empty() {
                r#"<p class="ntp-empty">Your 5 most visited pages will appear here</p>"#.to_string()
            } else {
                let mut tiles = String::new();
                for site in &top_sites {
                    let hue = site_monogram_hue(&site.host);
                    let initial = site_monogram_char(&site.title, &site.host);
                    let label = short_site_label(site);
                    let tooltip = format!("{} — {}", site.title, site.url);
                    tiles.push_str(&format!(
                        r#"<a class="ntp-shortcut" href="{}" title="{}">
  <span class="ntp-monogram" style="background:hsl({hue} 42% 38%)" aria-hidden="true">{}</span>
  <span class="ntp-shortcut-label">{}</span>
</a>"#,
                        escape_html(&site.url),
                        escape_html(&tooltip),
                        escape_html(&initial.to_string()),
                        escape_html(&label),
                    ));
                }
                format!(
                    r#"<nav class="ntp-shortcuts" aria-label="Most visited sites">{tiles}</nav>"#
                )
            };
            let search_template_json = serde_json::to_string(crate::DEFAULT_SEARCH_TEMPLATE)
                .unwrap_or_else(|_| "\"https://duckduckgo.com/?q=%s\"".to_string());
            (
                "New Tab — Astralis".to_string(),
                format!(
                    r#"<div class="ntp-shell">
  <h1 class="ntp-wordmark">Astralis</h1>
  <search class="ntp-search-wrap">
    <form id="ntp-search-form" class="ntp-search-form" role="search">
      <label class="sr-only" for="ntp-search">Search or enter web address</label>
      <svg class="ntp-search-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="11" cy="11" r="7"></circle>
        <line x1="20" y1="20" x2="16.65" y2="16.65"></line>
      </svg>
      <input
        id="ntp-search"
        class="ntp-search-input"
        name="q"
        type="search"
        placeholder="Search or enter web address"
        autocomplete="off"
        autocorrect="off"
        autocapitalize="none"
        spellcheck="false"
        enterkeyhint="search"
        autofocus
      >
      <button class="ntp-search-submit" type="submit" aria-label="Search or navigate">
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <line x1="5" y1="12" x2="19" y2="12"></line>
          <polyline points="12 5 19 12 12 19"></polyline>
        </svg>
      </button>
    </form>
  </search>
  {shortcuts_html}
</div>
<script>
(function() {{
  var SEARCH_TEMPLATE = {search_template_json};
  var form = document.getElementById('ntp-search-form');
  var input = document.getElementById('ntp-search');
  if (!form || !input) return;

  function resolveDestination(raw) {{
    var trimmed = raw.trim();
    if (!trimmed) return null;
    if (/^(https?|astralis|file|chrome-extension|moz-extension|astralis-extension):\/\//i.test(trimmed) || /^about:/i.test(trimmed)) {{
      return trimmed;
    }}
    if (/^(localhost(:\d+)?(\/.*)?|127\.0\.0\.1(:\d+)?(\/.*)?|\[::1\](:\d+)?(\/.*)?)$/i.test(trimmed)) {{
      return 'http://' + trimmed;
    }}
    if (!/\s/.test(trimmed) && /^[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?(\/.*)?$/i.test(trimmed)) {{
      return 'https://' + trimmed;
    }}
    return SEARCH_TEMPLATE.replace('%s', encodeURIComponent(trimmed));
  }}

  input.addEventListener('keydown', function(event) {{
    if (event.key === 'Enter') {{
      if (event.isComposing || event.keyCode === 229) {{
        return;
      }}
      event.preventDefault();
      if (typeof form.requestSubmit === 'function') {{
        form.requestSubmit();
      }} else {{
        var dest = resolveDestination(input.value);
        if (dest) window.location.assign(dest);
      }}
    }}
  }});

  form.addEventListener('submit', function(event) {{
    event.preventDefault();
    var dest = resolveDestination(input.value);
    if (dest) {{
      window.location.assign(dest);
    }}
  }});
}})();
</script>"#
                ),
            )
        }
    };

    let is_newtab_page = !matches!(
        page,
        "about"
            | "bookmarks"
            | "history"
            | "source"
            | "reader"
            | "incognito"
            | "settings"
            | "passwords"
            | "extensions"
            | "themes"
            | "security"
            | "blocked"
    );
    let body_class = if is_newtab_page {
        r#" class="page-newtab""#
    } else {
        ""
    };
    let meta_color_scheme = match profile.themes.read().active_theme().variant {
        astralis_theme::ThemeVariant::Dark => "dark light",
        astralis_theme::ThemeVariant::Light => "light dark",
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="{meta_color_scheme}">
<title>{}</title>
<style>
{css_vars}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 40px 24px;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--astralis-bg, var(--astralis-window-bg, #11131a));
  color: var(--astralis-text-primary, #eef1f8);
  line-height: 1.5;
}}
body.page-newtab {{
  padding: 24px;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
}}
body.page-newtab main {{
  width: 100%;
  max-width: 640px;
  margin: 0 auto;
  padding-bottom: 10vh;
}}
main {{ max-width: 960px; margin: 0 auto; }}
.sr-only {{
  position: absolute;
  clip-path: inset(50%);
  overflow: hidden;
  width: 1px;
  height: 1px;
  margin: -1px;
  padding: 0;
  border: 0;
  white-space: nowrap;
}}
.ntp-shell {{
  display: flex;
  flex-direction: column;
  align-items: center;
  width: 100%;
}}
.ntp-wordmark {{
  margin: 0 0 28px;
  font-size: clamp(3rem, 7vw, 4.5rem);
  font-weight: 600;
  letter-spacing: -0.03em;
  line-height: 1.05;
  color: var(--astralis-text-primary, #eef1f8);
  user-select: none;
}}
.ntp-search-wrap {{
  width: 100%;
  max-width: 584px;
}}
.ntp-search-form {{
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: 48px;
  padding: 0 8px 0 18px;
  border-radius: 9999px;
  background: var(--astralis-input-bg, #141824);
  border: 1px solid var(--astralis-input-border, #2b3245);
  box-shadow: 0 2px 12px rgba(0, 0, 0, 0.16);
  transition: border-color 140ms ease, box-shadow 140ms ease;
}}
.ntp-search-form:focus-within {{
  border-color: var(--astralis-input-focus-border, #6366f1);
  box-shadow: 0 4px 18px rgba(0, 0, 0, 0.24);
}}
.ntp-search-icon {{
  flex: 0 0 auto;
  color: var(--astralis-text-muted, #8b95ad);
}}
.ntp-search-input {{
  flex: 1 1 auto;
  min-width: 0;
  height: 100%;
  border: 0;
  background: transparent;
  color: var(--astralis-text-primary, #eef1f8);
  font: inherit;
  font-size: max(1rem, 1em);
  outline: none;
}}
.ntp-search-input::placeholder {{
  color: var(--astralis-text-muted, #8b95ad);
}}
.ntp-search-submit {{
  flex: 0 0 auto;
  width: 34px;
  height: 34px;
  border: 0;
  border-radius: 9999px;
  display: grid;
  place-items: center;
  cursor: pointer;
  background: transparent;
  color: var(--astralis-text-secondary, #b5bfd4);
}}
.ntp-search-submit:hover {{
  background: var(--astralis-panel-bg, #1a1e2a);
  color: var(--astralis-text-primary, #eef1f8);
}}
.ntp-search-submit:focus-visible {{
  outline: 2px solid var(--astralis-accent, #6366f1);
  outline-offset: 2px;
}}
.ntp-shortcuts {{
  display: flex;
  justify-content: center;
  gap: 16px;
  flex-wrap: wrap;
  margin-top: 32px;
  width: 100%;
  max-width: 600px;
}}
.ntp-shortcut {{
  width: 96px;
  padding: 12px 6px;
  border-radius: 12px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
  text-decoration: none;
  color: inherit;
  transition: background-color 140ms ease;
}}
.ntp-shortcut:hover {{
  background: var(--astralis-panel-bg, #1a1e2a);
}}
.ntp-shortcut:focus-visible {{
  outline: 2px solid var(--astralis-accent, #6366f1);
  outline-offset: 2px;
}}
.ntp-monogram {{
  width: 48px;
  height: 48px;
  border-radius: 50%;
  display: grid;
  place-items: center;
  font-size: 1.25rem;
  font-weight: 600;
  color: #ffffff;
  box-shadow: 0 2px 6px rgba(0, 0, 0, 0.2);
}}
.ntp-shortcut-label {{
  max-width: 84px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  text-align: center;
  font-size: 0.82rem;
  color: var(--astralis-text-secondary, #b5bfd4);
}}
.ntp-empty {{
  margin: 32px 0 0;
  font-size: 0.88rem;
  color: var(--astralis-text-muted, #8b95ad);
  text-align: center;
}}
.hero {{ margin-bottom: 24px; }}
.hero h1 {{ margin: 10px 0 8px; font-size: 2rem; letter-spacing: -0.02em; }}
.hero p {{ margin: 0; color: var(--astralis-text-secondary, #b5bfd4); max-width: 68ch; }}
.pill {{
  display: inline-block;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  background: var(--astralis-accent, #6366f1);
  color: #ffffff;
}}
.badge {{
  display: inline-block;
  padding: 1px 7px;
  margin-left: 6px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  background: var(--astralis-input-bg, #141824);
  border: 1px solid var(--astralis-accent, #6366f1);
  color: var(--astralis-accent, #6366f1);
}}
.danger-pill {{ background: var(--astralis-danger, #ef4444); }}
.controls {{ display: flex; flex-direction: column; gap: 10px; margin-bottom: 20px; }}
.search-input {{
  width: 100%;
  padding: 10px 14px;
  border-radius: var(--astralis-corner-radius, 8px);
  border: 1px solid var(--astralis-input-border, #2b3245);
  background: var(--astralis-input-bg, #141824);
  color: var(--astralis-text-primary, #eef1f8);
  font-size: 0.95rem;
}}
.search-input:focus {{ outline: none; border-color: var(--astralis-input-focus-border, #6366f1); }}
.pill-row {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.filter-pill {{
  cursor: pointer;
  padding: 5px 12px;
  border-radius: 999px;
  border: 1px solid var(--astralis-border, #2b3245);
  background: var(--astralis-panel-bg, #1a1e2a);
  color: var(--astralis-text-secondary, #b5bfd4);
  font-size: 0.84rem;
}}
.filter-pill.active {{
  background: var(--astralis-accent, #6366f1);
  border-color: var(--astralis-accent, #6366f1);
  color: #ffffff;
}}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px; }}
.tiles {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }}
.card, .tile {{
  background: var(--astralis-panel-bg, #1a1e2a);
  border: 1px solid var(--astralis-border, #2b3245);
  border-radius: var(--astralis-corner-radius, 10px);
  padding: 16px;
}}
.tile {{
  display: flex;
  flex-direction: column;
  gap: 4px;
  text-decoration: none;
  color: inherit;
}}
.tile:hover {{ border-color: var(--astralis-accent, #6366f1); }}
.card h3 {{ margin: 0 0 8px; font-size: 1rem; }}
.muted {{ color: var(--astralis-text-muted, #8b95ad); font-size: 0.9rem; }}
.row {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; }}
.swatches {{ display: flex; gap: 8px; margin-top: 8px; }}
.swatch {{ width: 24px; height: 24px; border-radius: 6px; border: 1px solid var(--astralis-border, #2b3245); }}
a {{ color: var(--astralis-accent, #6366f1); }}
code, kbd {{
  background: var(--astralis-input-bg, #141824);
  border: 1px solid var(--astralis-border, #2b3245);
  border-radius: 5px;
  padding: 1px 6px;
  font-size: 0.85em;
}}
table {{ width: 100%; border-collapse: collapse; font-size: 0.92rem; }}
th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--astralis-border, #2b3245); }}
th {{ color: var(--astralis-text-secondary, #b5bfd4); font-weight: 600; }}
.src-wrap {{ padding: 0; overflow-x: auto; }}
.src-table {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84rem; }}
.src-table td {{ border-bottom: none; padding: 1px 10px; vertical-align: top; }}
.src-table .ln {{
  width: 52px;
  text-align: right;
  color: var(--astralis-text-muted, #8b95ad);
  user-select: none;
  border-right: 1px solid var(--astralis-border, #2b3245);
}}
.src-table .src-code {{ white-space: pre-wrap; word-break: break-word; }}
body.reader-body-light {{ background: #fbfbfa; color: #1f2328; }}
body.reader-body-sepia {{ background: #f4ecd8; color: #3b2f20; }}
body.reader-body-dark {{ background: #14171f; color: #e6ebf5; }}
.reader-shell {{ max-width: 720px; margin: 0 auto; }}
.reader-toolbar {{
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  margin-bottom: 28px;
  border-radius: 10px;
  border: 1px solid var(--astralis-border, #2b3245);
  background: var(--astralis-panel-bg, #1a1e2a);
}}
.reader-theme-light .reader-toolbar {{ background: #f1f2f4; border-color: #d0d7de; }}
.reader-theme-sepia .reader-toolbar {{ background: #eadec3; border-color: #d2c19d; }}
.reader-theme-dark .reader-toolbar {{ background: #1d222e; border-color: #2f374a; }}
.reader-ctrl-group {{ display: flex; align-items: center; gap: 4px; }}
.reader-btn {{
  cursor: pointer;
  padding: 4px 9px;
  border-radius: 6px;
  border: 1px solid var(--astralis-border, #2b3245);
  background: transparent;
  color: inherit;
  font-size: 0.82rem;
}}
.reader-btn.active {{
  background: var(--astralis-accent, #6366f1);
  border-color: var(--astralis-accent, #6366f1);
  color: #ffffff;
}}
.reader-size-label {{ font-size: 0.8rem; min-width: 34px; text-align: center; opacity: 0.8; }}
.reader-orig-link {{ margin-left: auto; font-size: 0.84rem; text-decoration: none; font-weight: 600; }}
.reader-article {{ line-height: 1.72; }}
.reader-font-serif .reader-article {{ font-family: Georgia, "Times New Roman", Cambria, serif; }}
.reader-font-sans .reader-article {{ font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
.reader-font-mono .reader-article {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
.reader-title {{ margin: 0 0 10px; font-size: 2rem; line-height: 1.22; letter-spacing: -0.02em; }}
.reader-meta {{ margin: 0 0 28px; font-size: 0.88rem; opacity: 0.72; }}
.reader-content p {{ margin: 0 0 1.15em; }}
.reader-content h2, .reader-content h3, .reader-content h4 {{ margin: 1.6em 0 0.6em; line-height: 1.3; }}
.reader-content blockquote {{
  margin: 1.2em 0;
  padding: 0.2em 0 0.2em 1.1em;
  border-left: 3px solid var(--astralis-accent, #6366f1);
  opacity: 0.88;
}}
.reader-content pre {{
  overflow-x: auto;
  padding: 12px 14px;
  border-radius: 8px;
  background: rgba(127, 127, 127, 0.14);
  font-size: 0.85em;
}}
.reader-content pre code {{ background: none; border: none; padding: 0; }}
.reader-content ul, .reader-content ol {{ margin: 0 0 1.2em; padding-left: 1.5em; }}
.reader-content li {{ margin-bottom: 0.4em; }}
.reader-figure {{ margin: 1.5em 0; text-align: center; }}
.reader-figure img {{ max-width: 100%; height: auto; border-radius: 8px; }}
.reader-figure figcaption {{ margin-top: 6px; font-size: 0.82rem; opacity: 0.72; }}
.footer {{ margin-top: 32px; text-align: center; }}
</style>
</head>
<body{body_class}>
<main>
{body_html}
</main>
</body>
</html>"#,
        escape_html(&title),
    )
}

fn is_safe_reader_image_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.starts_with("data:image/") {
        return !trimmed.to_ascii_lowercase().starts_with("data:image/svg+xml");
    }
    Url::parse(trimmed)
        .map(|u| matches!(u.scheme(), "https" | "http"))
        .unwrap_or(false)
}

fn is_safe_original_link_url(raw: &str) -> bool {
    Url::parse(raw.trim())
        .map(|u| matches!(u.scheme(), "https" | "http" | "file"))
        .unwrap_or(false)
}

fn site_monogram_hue(host: &str) -> u16 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in host.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash % 360) as u16
}

fn site_monogram_char(title: &str, host: &str) -> char {
    let clean_host = host.strip_prefix("www.").unwrap_or(host);
    title
        .chars()
        .find(|c| c.is_alphanumeric())
        .or_else(|| clean_host.chars().find(|c| c.is_alphanumeric()))
        .unwrap_or('A')
        .to_ascii_uppercase()
}

fn short_site_label(site: &crate::profile::TopSite) -> String {
    let trimmed = site.title.trim();
    if !trimmed.is_empty() && !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        site.host
            .strip_prefix("www.")
            .unwrap_or(&site.host)
            .to_string()
    }
}

fn format_unix_utc_date(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|dt| format!("{:04}-{:02}-{:02}", dt.year(), u8::from(dt.month()), dt.day()))
        .unwrap_or_else(|_| "Unknown".to_string())
}

fn format_unix_utc_time(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|dt| format!("{:02}:{:02}:{:02}", dt.hour(), dt.minute(), dt.second()))
        .unwrap_or_else(|_| "--:--:--".to_string())
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Returns the Astralis [`UserScript`] injected into pages to provide:
/// 1. `globalThis.__astralisExtSend` RPC transport for MV2/MV3 extensions.
/// 2. WebAuthn / FIDO2 passkey support (`navigator.credentials.create` & `navigator.credentials.get`)
///    backed by `astralis-vault`'s ES256 / Ed25519 software authenticator over `astralis-rpc://`.
pub fn webauthn_bridge_script() -> UserScript {
    const SCRIPT: &str = r#"(function() {
  "use strict";
  if (globalThis.__astralisBridgeInstalled) return;
  globalThis.__astralisBridgeInstalled = true;

  function toBase64Url(input) {
    let bytes;
    if (input instanceof ArrayBuffer) {
      bytes = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else if (typeof input === "string") {
      bytes = new TextEncoder().encode(input);
    } else {
      bytes = new Uint8Array(0);
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromBase64Url(b64url) {
    const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  async function callRpc(endpoint, payloadObj) {
    const encoded = toBase64Url(JSON.stringify(payloadObj));
    const url = encoded.length < 1800
      ? "astralis-rpc://" + endpoint + "?payload=" + encodeURIComponent(encoded)
      : "astralis-rpc://" + endpoint;
    const resp = await fetch(url, {
      method: "POST",
      headers: { "X-Astralis-Rpc-Payload": encoded }
    });
    const data = await resp.json();
    if (!resp.ok || !data || data.ok === false) {
      throw new Error((data && data.error) || ("Astralis RPC error HTTP " + resp.status));
    }
    return data;
  }

  globalThis.__astralisExtSend = async function(extensionId, method, params) {
    const data = await callRpc("extension/api", { extensionId, method, params });
    return data.result;
  };

  if (typeof navigator !== "undefined") {
    const origCredentials = navigator.credentials || {};
    const origCreate = typeof origCredentials.create === "function"
      ? origCredentials.create.bind(origCredentials)
      : null;
    const origGet = typeof origCredentials.get === "function"
      ? origCredentials.get.bind(origCredentials)
      : null;

    if (typeof globalThis.PublicKeyCredential === "undefined") {
      globalThis.PublicKeyCredential = function PublicKeyCredential() {};
    }
    globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = function() {
      return Promise.resolve(true);
    };
    globalThis.PublicKeyCredential.isConditionalMediationAvailable = function() {
      return Promise.resolve(true);
    };

    const bridge = {
      async create(options) {
        if (!options || !options.publicKey) {
          if (origCreate) return origCreate(options);
          throw new TypeError("Unsupported credential creation options");
        }
        const pk = options.publicKey;
        const rpId = (pk.rp && pk.rp.id) || location.hostname;
        const rpName = (pk.rp && pk.rp.name) || rpId;
        const algs = Array.isArray(pk.pubKeyCredParams)
          ? pk.pubKeyCredParams.map(function(p) { return p.alg; }).filter(function(a) { return typeof a === "number"; })
          : [-7, -8];
        const data = await callRpc("webauthn/create", {
          rpId: rpId,
          rpName: rpName,
          origin: location.origin,
          userIdB64url: toBase64Url(pk.user && pk.user.id),
          userName: (pk.user && pk.user.name) || "",
          userDisplayName: (pk.user && pk.user.displayName) || "",
          challengeB64url: toBase64Url(pk.challenge),
          pubKeyCredParams: algs,
          discoverable: true,
          crossOrigin: window.top !== window.self
        });
        const c = data.credential;
        const pubKeyBuf = fromBase64Url(c.public_key_spki_b64url);
        const authDataBuf = fromBase64Url(c.authenticator_data_b64url);
        return {
          id: c.id,
          rawId: fromBase64Url(c.raw_id_b64url),
          type: c.type || "public-key",
          authenticatorAttachment: "platform",
          response: {
            clientDataJSON: fromBase64Url(c.client_data_json_b64url),
            attestationObject: fromBase64Url(c.attestation_object_b64url),
            getAuthenticatorData: function() { return authDataBuf; },
            getPublicKey: function() { return pubKeyBuf; },
            getPublicKeyAlgorithm: function() { return c.public_key_algorithm; },
            getTransports: function() { return (c.transports || ["internal"]).slice(); }
          },
          getClientExtensionResults: function() { return {}; }
        };
      },
      async get(options) {
        if (!options || !options.publicKey) {
          if (origGet) return origGet(options);
          throw new TypeError("Unsupported credential request options");
        }
        const pk = options.publicKey;
        const rpId = pk.rpId || location.hostname;
        const allowCredentials = Array.isArray(pk.allowCredentials)
          ? pk.allowCredentials.map(function(c) { return toBase64Url(c.id); })
          : [];
        const data = await callRpc("webauthn/get", {
          rpId: rpId,
          origin: location.origin,
          challengeB64url: toBase64Url(pk.challenge),
          allowCredentials: allowCredentials,
          crossOrigin: window.top !== window.self
        });
        const a = data.assertion;
        return {
          id: a.id,
          rawId: fromBase64Url(a.raw_id_b64url),
          type: a.type || "public-key",
          authenticatorAttachment: "platform",
          response: {
            clientDataJSON: fromBase64Url(a.client_data_json_b64url),
            authenticatorData: fromBase64Url(a.authenticator_data_b64url),
            signature: fromBase64Url(a.signature_b64url),
            userHandle: fromBase64Url(a.user_handle_b64url)
          },
          getClientExtensionResults: function() { return {}; }
        };
      }
    };

    try {
      Object.defineProperty(navigator, "credentials", {
        value: bridge,
        configurable: true,
        enumerable: true
      });
    } catch (_err) {
      if (navigator.credentials) {
        navigator.credentials.create = bridge.create;
        navigator.credentials.get = bridge.get;
      }
    }
  }
})();"#;
    UserScript::new(SCRIPT.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_internal_pages_with_theme_css() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        for slug in [
            "newtab",
            "about",
            "bookmarks",
            "history",
            "source",
            "reader",
            "settings",
            "passwords",
            "extensions",
            "themes",
            "security",
            "incognito",
            "blocked",
        ] {
            let html = render_internal_page(
                &profile,
                slug,
                Some("url=http%3A%2F%2Fexample.com&reason=Blocked"),
                slug == "incognito",
            );
            assert!(html.contains("<!doctype html>"), "missing doctype for {slug}");
            assert!(
                html.contains("--astralis-window-bg"),
                "missing theme CSS vars for {slug}"
            );
        }
    }

    #[test]
    fn renders_bookmarks_with_folder_grouping_and_search() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        profile
            .add_bookmark_in_folder(
                "Servo Docs".into(),
                "https://servo.org/docs".into(),
                "Bookmarks Bar".into(),
                true,
            )
            .unwrap();
        profile
            .add_bookmark_in_folder(
                "Rust Book <2024>".into(),
                "https://doc.rust-lang.org/book/".into(),
                "Reading".into(),
                false,
            )
            .unwrap();

        let html = render_internal_page(&profile, "bookmarks", None, false);
        assert!(html.contains("id=\"bm-search\""));
        assert!(html.contains("data-folder=\"Bookmarks Bar\""));
        assert!(html.contains("data-folder=\"Reading\""));
        assert!(html.contains("Servo Docs"));
        assert!(html.contains("★ Bar"));
        assert!(html.contains("Rust Book &lt;2024&gt;"));
    }

    #[test]
    fn renders_history_and_view_source_safely() {
        let tmp = tempfile::TempDir::new().unwrap();
        let profile = BrowserProfile::open_at(
            tmp.path().join("proto_hist"),
            tmp.path().join("proto_cfg"),
        )
        .unwrap();
        let u = Url::parse("https://webassembly.org/features/").unwrap();
        profile.record_history(&u, "WebAssembly Features", false);

        let hist_html = render_internal_page(&profile, "history", None, false);
        assert!(hist_html.contains("id=\"hist-search\""));
        assert!(hist_html.contains("WebAssembly Features"));
        assert!(hist_html.contains("https://webassembly.org/features/"));

        let rpc_ctx = RpcContext::new();
        let doc_id = rpc_ctx.store_view_source(
            "https://example.com".into(),
            "<!doctype html>\n<html><script>alert(1)</script></html>".into(),
        );
        let src_html = render_internal_page_with_ctx(
            &profile,
            Some(&rpc_ctx),
            "source",
            Some(&format!("id={doc_id}")),
            false,
        );
        assert!(src_html.contains("View Source: https://example.com"));
        assert!(!src_html.contains("<script>alert(1)</script>"));
        assert!(src_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn escapes_xss_in_blocked_page() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        let html = render_internal_page(
            &profile,
            "blocked",
            Some("url=http%3A%2F%2Fevil.test&reason=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
            false,
        );
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    #[test]
    fn extracts_internal_page_slug() {
        assert_eq!(
            extract_internal_page_name(&Url::parse("astralis://newtab").unwrap()),
            "newtab"
        );
        assert_eq!(
            extract_internal_page_name(&Url::parse("astralis:settings").unwrap()),
            "settings"
        );
    }

    #[test]
    fn renders_clean_newtab_with_search_and_top_five_most_visited() {
        let tmp = tempfile::TempDir::new().unwrap();
        let profile = BrowserProfile::open_at(
            tmp.path().join("ntp_prof"),
            tmp.path().join("ntp_cfg"),
        )
        .unwrap();

        // Empty history shows calm hint and accessible search form with color-scheme meta.
        let empty_html = render_internal_page(&profile, "newtab", None, false);
        assert!(empty_html.contains(r#"<meta name="color-scheme""#));
        assert!(empty_html.contains(r#"id="ntp-search""#));
        assert!(empty_html.contains(r#"for="ntp-search""#));
        assert!(empty_html.contains("event.isComposing || event.keyCode === 229"));
        assert!(empty_html.contains("Your 5 most visited pages will appear here"));

        // Populate 6 sites with distinct visit frequencies.
        let sites = [
            ("https://servo.org/", "Servo", 6),
            ("https://rust-lang.org/", "Rust", 5),
            ("https://thetest.com/tests/browser", "TheTest", 4),
            ("https://testyourbrowser.com/", "TestYourBrowser", 3),
            ("https://github.com/", "GitHub", 2),
            ("https://sixth.example/", "Sixth", 1),
        ];
        for (raw, title, count) in sites {
            let u = Url::parse(raw).unwrap();
            for _ in 0..count {
                profile.record_history(&u, title, false);
            }
        }

        let html = render_internal_page(&profile, "newtab", None, false);
        assert!(!html.contains("Your 5 most visited pages will appear here"));
        assert!(html.contains("https://servo.org/"));
        assert!(html.contains("https://rust-lang.org/"));
        assert!(html.contains("https://thetest.com/tests/browser"));
        assert!(html.contains("https://testyourbrowser.com/"));
        assert!(html.contains("https://github.com/"));
        assert!(!html.contains("https://sixth.example/"));
        // Verify frequency ordering (servo.org appears before github.com).
        assert!(html.find("https://servo.org/").unwrap() < html.find("https://github.com/").unwrap());
    }

    #[test]
    fn renders_settings_with_media_and_drm_card() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        let html = render_internal_page(&profile, "settings", None, false);
        assert!(html.contains("Media &amp; DRM"));
        assert!(html.contains("Graphics &amp; Hardware Acceleration"));
        assert!(html.contains("org.w3.clearkey"));
        assert!(html.contains("Not configured"));

        let rpc_ctx = RpcContext::new();
        rpc_ctx.set_graphics_accel(crate::drm::GraphicsAccelStatus::from_gl_info(
            "AMD Radeon <RX 7900>".to_string(),
            "AMD".to_string(),
            "4.6 Core".to_string(),
            true,
        ));
        let hw_html = render_internal_page_with_ctx(&profile, Some(&rpc_ctx), "settings", None, false);
        assert!(hw_html.contains("Hardware GPU (WebRender)"));
        assert!(hw_html.contains("AMD Radeon &lt;RX 7900&gt;"));
        assert!(hw_html.contains("Vendor: AMD · OpenGL: 4.6 Core"));
    }

    #[test]
    fn renders_reader_document_safely_with_controls_and_ring_eviction() {
        let profile = BrowserProfile::new_ephemeral().unwrap();
        let rpc_ctx = RpcContext::new();

        // Store 26 documents to verify ring eviction at MAX_READER_DOCS (24).
        let mut ids = Vec::new();
        for i in 0..26 {
            let id = rpc_ctx.store_reader_document(ReaderDocument {
                url: format!("https://example.org/article-{i}"),
                title: format!("Article {i}"),
                byline: None,
                site_name: Some("example.org".into()),
                reading_time_min: 2,
                blocks: vec![ReaderBlock::Paragraph(format!("Body {i}"))],
            });
            ids.push(id);
        }
        assert!(rpc_ctx.get_reader_document(&ids[0]).is_none());
        assert!(rpc_ctx.get_reader_document(&ids[1]).is_none());
        assert!(rpc_ctx.get_reader_document(&ids[2]).is_some());
        assert!(rpc_ctx.get_reader_document(&ids[25]).is_some());

        // Store a full document with XSS payloads and all ReaderBlock variants.
        let doc_id = rpc_ctx.store_reader_document(ReaderDocument {
            url: "https://servo.org/blog/post".into(),
            title: "Rust & <script>alert(1)</script>".into(),
            byline: Some("Jane <b>Doe</b>".into()),
            site_name: Some("Servo Blog".into()),
            reading_time_min: 4,
            blocks: vec![
                ReaderBlock::Heading {
                    level: 2,
                    text: "Intro <img onerror=alert(1)>".into(),
                },
                ReaderBlock::Paragraph("Safe paragraph & text.".into()),
                ReaderBlock::Blockquote("A wise quote.".into()),
                ReaderBlock::Code("let x = 1 < 2;".into()),
                ReaderBlock::List {
                    ordered: true,
                    items: vec!["One".into(), "Two".into()],
                },
                ReaderBlock::Image {
                    src: "https://servo.org/pic.png".into(),
                    alt: "Diagram".into(),
                },
                ReaderBlock::Image {
                    src: "javascript:alert(1)".into(),
                    alt: "Evil".into(),
                },
            ],
        });

        let html = render_internal_page_with_ctx(
            &profile,
            Some(&rpc_ctx),
            "reader",
            Some(&format!("id={doc_id}")),
            false,
        );
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("javascript:alert(1)"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Servo Blog · By Jane &lt;b&gt;Doe&lt;/b&gt; · 4 min read"));
        assert!(html.contains("View Original"));
        assert!(html.contains("https://servo.org/blog/post"));
        assert!(html.contains("id=\"rd-dec\""));
        assert!(html.contains("id=\"rd-inc\""));
        assert!(html.contains("data-font=\"serif\""));
        assert!(html.contains("data-font=\"sans\""));
        assert!(html.contains("data-font=\"mono\""));
        assert!(html.contains("data-theme=\"light\""));
        assert!(html.contains("data-theme=\"sepia\""));
        assert!(html.contains("data-theme=\"dark\""));
        assert!(html.contains("<blockquote>A wise quote.</blockquote>"));
        assert!(html.contains("<pre><code>let x = 1 &lt; 2;</code></pre>"));
        assert!(html.contains("<ol>\n<li>One</li>\n<li>Two</li>\n</ol>"));
        assert!(html.contains(r#"<img src="https://servo.org/pic.png""#));
    }
}
