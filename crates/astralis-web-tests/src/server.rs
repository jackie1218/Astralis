//! In-process multi-origin local HTTP + WebSocket test server for Web-Spec conformance tests.
//!
//! Binds three ephemeral loopback listeners on `127.0.0.1:0`:
//! - **Origin A** (`http://127.0.0.1:<port_a>`): Primary page & API origin.
//! - **Origin B** (`http://127.0.0.1:<port_b>`): Cross-origin peer for CORS, CSP, Referrer-Policy,
//!   and cookie isolation tests.
//! - **WebSocket Echo Server** (`ws://127.0.0.1:<ws_port>/ws`): Full RFC 6455 text & binary echo.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use tungstenite::Message;
use url::Url;

/// A custom dynamically registered HTTP route.
#[derive(Clone, Debug)]
pub struct DynamicRoute {
    pub status: StatusCode,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Multi-origin HTTP + WebSocket in-process test server.
pub struct TestServer {
    origin_a_addr: SocketAddr,
    origin_b_addr: SocketAddr,
    ws_addr: SocketAddr,
    routes_a: Arc<RwLock<HashMap<String, DynamicRoute>>>,
    routes_b: Arc<RwLock<HashMap<String, DynamicRoute>>>,
    next_inline_id: AtomicU64,
    shutdown_a: Option<oneshot::Sender<()>>,
    shutdown_b: Option<oneshot::Sender<()>>,
    ws_shutdown: Arc<AtomicBool>,
    ws_thread: Option<JoinHandle<()>>,
    runtime: Option<Runtime>,
}

impl TestServer {
    /// Starts Origin A, Origin B, and the WebSocket echo server on ephemeral loopback ports.
    pub fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("Failed to build Tokio runtime for TestServer");

        let routes_a = Arc::new(RwLock::new(HashMap::new()));
        let routes_b = Arc::new(RwLock::new(HashMap::new()));

        let (origin_a_addr, shutdown_a) = spawn_http_server(&runtime, "origin-a", routes_a.clone());
        let (origin_b_addr, shutdown_b) = spawn_http_server(&runtime, "origin-b", routes_b.clone());

        let ws_shutdown = Arc::new(AtomicBool::new(false));
        let (ws_addr, ws_thread) = spawn_ws_echo_server(ws_shutdown.clone());

        Self {
            origin_a_addr,
            origin_b_addr,
            ws_addr,
            routes_a,
            routes_b,
            next_inline_id: AtomicU64::new(1),
            shutdown_a: Some(shutdown_a),
            shutdown_b: Some(shutdown_b),
            ws_shutdown,
            ws_thread: Some(ws_thread),
            runtime: Some(runtime),
        }
    }

    /// Primary HTTP origin (`http://127.0.0.1:<port_a>`).
    pub fn origin_a(&self) -> String {
        format!("http://127.0.0.1:{}", self.origin_a_addr.port())
    }

    /// Secondary cross-origin HTTP origin (`http://127.0.0.1:<port_b>`).
    pub fn origin_b(&self) -> String {
        format!("http://127.0.0.1:{}", self.origin_b_addr.port())
    }

    /// Port of Origin A.
    pub fn port_a(&self) -> u16 {
        self.origin_a_addr.port()
    }

    /// Port of Origin B.
    pub fn port_b(&self) -> u16 {
        self.origin_b_addr.port()
    }

    /// Full WebSocket echo URL (`ws://127.0.0.1:<ws_port>/ws`).
    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.ws_addr.port())
    }

    /// Builds a [`Url`] on Origin A for `path` (which should start with `/`).
    pub fn url_a(&self, path: &str) -> Url {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        Url::parse(&format!("{}{}", self.origin_a(), normalized))
            .expect("Valid Origin A test URL")
    }

    /// Builds a [`Url`] on Origin B for `path` (which should start with `/`).
    pub fn url_b(&self, path: &str) -> Url {
        let normalized = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        Url::parse(&format!("{}{}", self.origin_b(), normalized))
            .expect("Valid Origin B test URL")
    }

    /// Registers an HTML document at a unique path on Origin A and returns its URL.
    pub fn register_inline_html(&self, html: impl Into<String>) -> Url {
        let id = self.next_inline_id.fetch_add(1, Ordering::Relaxed);
        let path = format!("/__inline/{id}");
        self.register_html(&path, html)
    }

    /// Registers an HTML document at `path` on Origin A and returns its URL.
    pub fn register_html(&self, path: &str, html: impl Into<String>) -> Url {
        self.register_route(
            path,
            StatusCode::OK,
            "text/html; charset=utf-8",
            Vec::new(),
            html.into().into_bytes(),
        )
    }

    /// Registers an HTML document at `path` on Origin B and returns its URL.
    pub fn register_html_b(&self, path: &str, html: impl Into<String>) -> Url {
        self.register_route_b(
            path,
            StatusCode::OK,
            "text/html; charset=utf-8",
            Vec::new(),
            html.into().into_bytes(),
        )
    }

    /// Registers an arbitrary route on Origin A and returns its URL.
    pub fn register_route(
        &self,
        path: &str,
        status: StatusCode,
        content_type: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Url {
        let normalized = normalize_path(path);
        self.routes_a.write().unwrap().insert(
            normalized.clone(),
            DynamicRoute {
                status,
                content_type: content_type.to_string(),
                headers,
                body,
            },
        );
        self.url_a(&normalized)
    }

    /// Registers an arbitrary route on Origin B and returns its URL.
    pub fn register_route_b(
        &self,
        path: &str,
        status: StatusCode,
        content_type: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Url {
        let normalized = normalize_path(path);
        self.routes_b.write().unwrap().insert(
            normalized.clone(),
            DynamicRoute {
                status,
                content_type: content_type.to_string(),
                headers,
                body,
            },
        );
        self.url_b(&normalized)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_a.take() {
            let _ = tx.send(());
        }
        if let Some(tx) = self.shutdown_b.take() {
            let _ = tx.send(());
        }
        self.ws_shutdown.store(true, Ordering::Relaxed);
        // Nudge the WS listener so it observes the shutdown flag immediately.
        let _ = std::net::TcpStream::connect(self.ws_addr);
        if let Some(handle) = self.ws_thread.take() {
            let _ = handle.join();
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_millis(500));
        }
    }
}

fn normalize_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn spawn_http_server(
    runtime: &Runtime,
    label: &'static str,
    routes: Arc<RwLock<HashMap<String, DynamicRoute>>>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let std_listener =
        StdTcpListener::bind("127.0.0.1:0").expect("Failed to bind loopback HTTP listener");
    std_listener
        .set_nonblocking(true)
        .expect("Failed to set HTTP listener non-blocking");
    let addr = std_listener
        .local_addr()
        .expect("Failed to query HTTP listener local_addr");

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    runtime.spawn(async move {
        let listener =
            TcpListener::from_std(std_listener).expect("Failed to adopt Tokio TcpListener");
        loop {
            let stream = tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    }
                }
                _ = &mut shutdown_rx => {
                    break;
                }
            };

            let routes = routes.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let routes = routes.clone();
                    async move { Ok::<_, Infallible>(handle_http_request(req, label, &routes).await) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    (addr, shutdown_tx)
}

async fn handle_http_request(
    req: Request<Incoming>,
    origin_label: &'static str,
    routes: &Arc<RwLock<HashMap<String, DynamicRoute>>>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query = uri.query().unwrap_or("").to_string();

    let mut header_map = serde_json::Map::new();
    for (k, v) in req.headers() {
        if let Ok(val_str) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), json!(val_str));
        }
    }

    // 1. Check dynamically registered routes first (exact path match).
    if let Some(route) = routes.read().unwrap().get(&path).cloned() {
        return build_response(route.status, &route.content_type, &route.headers, route.body);
    }

    // 2. Built-in conformance & integration endpoints.
    match path.as_str() {
        "/" => build_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            &[],
            format!(
                "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
                 <title>Astralis Test Origin ({origin_label})</title></head>\
                 <body><h1 id=\"origin\">{origin_label}</h1></body></html>"
            )
            .into_bytes(),
        ),

        "/api/echo" => {
            let body_bytes = match req.into_body().collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(_) => Bytes::new(),
            };
            let body_text = String::from_utf8_lossy(&body_bytes).into_owned();
            let payload = json!({
                "origin": origin_label,
                "method": method.as_str(),
                "path": path,
                "query": query,
                "headers": header_map,
                "body": body_text,
            });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &[],
                payload.to_string().into_bytes(),
            )
        },

        "/api/cors-allow" => {
            let cors_headers = vec![
                ("Access-Control-Allow-Origin".into(), "*".into()),
                (
                    "Access-Control-Allow-Methods".into(),
                    "GET, POST, PUT, DELETE, OPTIONS".into(),
                ),
                ("Access-Control-Allow-Headers".into(), "*".into()),
            ];
            if method == Method::OPTIONS {
                build_response(StatusCode::NO_CONTENT, "text/plain", &cors_headers, Vec::new())
            } else {
                let payload = json!({
                    "cors": "allowed",
                    "origin": origin_label,
                    "method": method.as_str(),
                });
                build_response(
                    StatusCode::OK,
                    "application/json; charset=utf-8",
                    &cors_headers,
                    payload.to_string().into_bytes(),
                )
            }
        },

        "/api/cors-deny" => {
            let payload = json!({
                "cors": "denied",
                "origin": origin_label,
            });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &[],
                payload.to_string().into_bytes(),
            )
        },

        "/api/csp-strict" => {
            let headers = vec![(
                "Content-Security-Policy".into(),
                "script-src 'self' 'nonce-astralis123'".into(),
            )];
            let html = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>CSP Strict Test</title></head>
<body>
  <div id="csp-root">CSP Test</div>
  <script nonce="astralis123">window.__cspNonceRan = true;</script>
  <script>window.__cspInlineRan = true;</script>
</body>
</html>"#;
            build_response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                &headers,
                html.as_bytes().to_vec(),
            )
        },

        "/api/set-cookie" => {
            let params = parse_query_params(&query);
            let name = params
                .get("name")
                .map(String::as_str)
                .unwrap_or("astralis_http");
            let value = params
                .get("value")
                .map(String::as_str)
                .unwrap_or("from_server");
            let mut set_cookie = format!("{name}={value}; Path=/");
            if params.get("httponly").is_some_and(|v| v == "1" || v == "true") {
                set_cookie.push_str("; HttpOnly");
            }
            if let Some(max_age) = params.get("max_age") {
                set_cookie.push_str(&format!("; Max-Age={max_age}"));
            }
            let headers = vec![("Set-Cookie".into(), set_cookie)];
            let payload = json!({ "set": true, "name": name, "value": value });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &headers,
                payload.to_string().into_bytes(),
            )
        },

        "/api/cookies" => {
            let cookie_header = header_map
                .get("cookie")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let payload = json!({
                "cookie": cookie_header,
                "origin": origin_label,
            });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &[],
                payload.to_string().into_bytes(),
            )
        },

        "/api/sse" => {
            let headers = vec![
                ("Cache-Control".into(), "no-cache".into()),
                ("Access-Control-Allow-Origin".into(), "*".into()),
            ];
            let body = "id: 1\ndata: hello-sse-1\n\nid: 2\nevent: custom\ndata: hello-sse-2\n\n";
            build_response(
                StatusCode::OK,
                "text/event-stream; charset=utf-8",
                &headers,
                body.as_bytes().to_vec(),
            )
        },

        "/api/referrer" => {
            let referer = header_map
                .get("referer")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let headers = vec![("Access-Control-Allow-Origin".into(), "*".into())];
            let payload = json!({
                "referer": referer,
                "origin": origin_label,
            });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &headers,
                payload.to_string().into_bytes(),
            )
        },

        "/api/delay" => {
            let params = parse_query_params(&query);
            let delay_ms: u64 = params
                .get("ms")
                .and_then(|v| v.parse().ok())
                .unwrap_or(2000)
                .min(10_000);
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let payload = json!({ "delayed_ms": delay_ms });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &[],
                payload.to_string().into_bytes(),
            )
        },

        "/blocked-by-mv3" => {
            let payload = json!({ "resource": "blocked-by-mv3", "reached": true });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &[],
                payload.to_string().into_bytes(),
            )
        },

        "/blocked-by-mv3/allowed" => {
            let payload = json!({ "resource": "blocked-by-mv3/allowed", "reached": true });
            build_response(
                StatusCode::OK,
                "application/json; charset=utf-8",
                &[],
                payload.to_string().into_bytes(),
            )
        },

        "/tracker.js" => build_response(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            &[],
            b"window.__trackerLoaded = true;\n".to_vec(),
        ),

        "/normal.js" => build_response(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            &[],
            b"window.__normalScriptLoaded = true;\n".to_vec(),
        ),

        _ => build_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            &[],
            format!("Not Found: {path}").into_bytes(),
        ),
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

fn build_response(
    status: StatusCode,
    content_type: &str,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, content_type);

    for (name, value) in extra_headers {
        if let (Ok(hname), Ok(hval)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            builder = builder.header(hname, hval);
        }
    }

    builder
        .body(Full::new(Bytes::from(body)))
        .expect("Valid HTTP response")
}

fn spawn_ws_echo_server(shutdown: Arc<AtomicBool>) -> (SocketAddr, JoinHandle<()>) {
    let listener =
        StdTcpListener::bind("127.0.0.1:0").expect("Failed to bind loopback WebSocket listener");
    listener
        .set_nonblocking(true)
        .expect("Failed to set WebSocket listener non-blocking");
    let addr = listener
        .local_addr()
        .expect("Failed to query WebSocket listener local_addr");

    let handle = std::thread::Builder::new()
        .name("astralis-test-ws-echo".to_string())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        std::thread::spawn(move || {
                            let mut ws = match tungstenite::accept(stream) {
                                Ok(ws) => ws,
                                Err(err) => {
                                    eprintln!("[astralis-web-tests ws] handshake failed: {err:?}");
                                    return;
                                },
                            };
                            loop {
                                match ws.read() {
                                    Ok(msg @ (Message::Text(_) | Message::Binary(_))) => {
                                        if let Err(err) = ws.send(msg) {
                                            eprintln!("[astralis-web-tests ws] send failed: {err:?}");
                                            break;
                                        }
                                    },
                                    Ok(Message::Ping(payload)) => {
                                        if ws.send(Message::Pong(payload)).is_err() {
                                            break;
                                        }
                                    },
                                    Ok(Message::Close(_)) => {
                                        let _ = ws.flush();
                                        break;
                                    },
                                    Err(tungstenite::Error::ConnectionClosed)
                                    | Err(tungstenite::Error::AlreadyClosed) => break,
                                    Err(err) => {
                                        eprintln!("[astralis-web-tests ws] read failed: {err:?}");
                                        break;
                                    },
                                    Ok(_) => {},
                                }
                            }
                        });
                    },
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    },
                    Err(_) => break,
                }
            }
        })
        .expect("Failed to spawn WebSocket echo server thread");

    (addr, handle)
}
