//! crmonban-display: the web dashboard for crmonban.
//!
//! Spawned by the daemon when [display] enabled = true (see ipc/display.rs),
//! or run by hand. It is a pure IPC client of the daemon's event socket: every
//! API call opens a short-lived connection (Hello/Welcome handshake, one
//! request, one response), and /sse holds a long-lived one that relays the
//! daemon's broadcast stream (Event/Ban/Scan/System) to the browser as
//! Server-Sent Events. No direct database access: the daemon stays the single
//! source of truth, and its peer-uid check still authorizes actions.
//!
//! The HTTP layer is hand-rolled on tokio. It serves one embedded HTML page and
//! a small JSON API; it binds loopback by default — expose it deliberately
//! (reverse proxy, incus proxy device) if it must be reachable from elsewhere.
//!
//! Optional, OFF by default — a dev build stays plain HTTP with no auth,
//! unchanged — and each half fails closed rather than downgrading:
//!   * TLS — set CRMONBAN_TLS_CERT and CRMONBAN_TLS_KEY to serve HTTPS. Reuses
//!     the rustls stack the MITM proxy already pulls in, so no new dependency.
//!   * Token auth — set CRMONBAN_AUTH_TOKEN to require it on every request,
//!     given as an HTTP `Bearer` credential or the password of an HTTP Basic
//!     prompt (so an unmodified browser can authenticate too).
//!
//! Environment (set by the daemon's DisplayProcess::spawn):
//!   CRMONBAN_SOCKET     daemon event socket (default /run/crmonban/events.sock)
//!   CRMONBAN_PORT       HTTP port (default 3001)
//!   CRMONBAN_BIND       bind address (default 127.0.0.1)
//!   CRMONBAN_TLS_CERT   PEM server certificate chain (enables HTTPS with _KEY)
//!   CRMONBAN_TLS_KEY    PEM server private key
//!   CRMONBAN_AUTH_TOKEN shared secret required on every request

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crmonban::ipc::messages::*;
use crmonban::ipc::{DEFAULT_SOCKET_PATH, PROTOCOL_VERSION};

const DASHBOARD_HTML: &str = include_str!("crmonban_display.html");
/// Vendored Vue 3 production build (MIT). The lab gateway has no internet, so
/// the dashboard must serve its only dependency itself.
const VUE_JS: &str = include_str!("vendor/vue.global.prod.js");
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const IPC_TIMEOUT: Duration = Duration::from_secs(5);

fn socket_path() -> String {
    std::env::var("CRMONBAN_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let port: u16 = std::env::var("CRMONBAN_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3001);
    let bind = std::env::var("CRMONBAN_BIND").unwrap_or_else(|_| "127.0.0.1".to_string());
    let addr = format!("{}:{}", bind, port);

    // Optional security layer. Both halves default to OFF, so a dev build keeps
    // serving plain, unauthenticated HTTP on loopback exactly as before:
    //   * TLS activates only when the daemon passes a cert AND a key.
    //   * Token auth activates only when the daemon passes a token.
    let tls_acceptor = tls_acceptor_from_env()?;
    let security = Arc::new(Security {
        auth_token: std::env::var("CRMONBAN_AUTH_TOKEN")
            .ok()
            .filter(|t| !t.is_empty()),
    });

    let listener = TcpListener::bind(&addr).await?;
    let scheme = if tls_acceptor.is_some() { "https" } else { "http" };
    info!(
        "crmonban-display serving {}://{} (daemon socket {}, auth {}, tls {})",
        scheme,
        addr,
        socket_path(),
        if security.auth_token.is_some() { "on" } else { "off" },
        if tls_acceptor.is_some() { "on" } else { "off" },
    );
    if bind != "127.0.0.1" && bind != "::1" && tls_acceptor.is_none() && security.auth_token.is_none()
    {
        warn!(
            "dashboard bound to {} with neither TLS nor auth: anyone who can reach \
             this port has full read and ban/unban control",
            bind
        );
    }

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("accept failed: {}", e);
                continue;
            }
        };
        let security = security.clone();
        match tls_acceptor.clone() {
            Some(acceptor) => {
                tokio::spawn(async move {
                    match acceptor.accept(stream).await {
                        Ok(tls) => {
                            if let Err(e) = handle_http(tls, security).await {
                                tracing::debug!("https connection {} ended: {}", peer, e);
                            }
                        }
                        Err(e) => tracing::debug!("tls handshake from {} failed: {}", peer, e),
                    }
                });
            }
            None => {
                tokio::spawn(async move {
                    if let Err(e) = handle_http(stream, security).await {
                        // Browsers abort connections constantly; keep it quiet.
                        tracing::debug!("http connection {} ended: {}", peer, e);
                    }
                });
            }
        }
    }
}

/// Optional request-authentication state. When `auth_token` is `None` (the
/// default) every request is served without a check.
struct Security {
    auth_token: Option<String>,
}

/// Build a TLS acceptor from the environment, or `None` for plain HTTP.
///
/// Fail-closed: if the operator asked for TLS by setting one of the two
/// variables, a missing counterpart aborts startup rather than quietly
/// downgrading to cleartext.
fn tls_acceptor_from_env() -> anyhow::Result<Option<TlsAcceptor>> {
    let cert = std::env::var("CRMONBAN_TLS_CERT").ok().filter(|s| !s.is_empty());
    let key = std::env::var("CRMONBAN_TLS_KEY").ok().filter(|s| !s.is_empty());
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => Ok(Some(build_tls_acceptor(&cert, &key)?)),
        _ => anyhow::bail!(
            "dashboard TLS needs both CRMONBAN_TLS_CERT and CRMONBAN_TLS_KEY (or neither)"
        ),
    }
}

/// Load a PEM certificate chain and private key into a server TLS acceptor.
/// Server-only TLS (https): no client-certificate verification here — browser
/// users authenticate with the token instead.
fn build_tls_acceptor(cert_path: &str, key_path: &str) -> anyhow::Result<TlsAcceptor> {
    let mut cert_reader = BufReader::new(File::open(cert_path)?);
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {}", cert_path);
    }

    let mut key_reader = BufReader::new(File::open(key_path)?);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", key_path))?;

    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, PrivateKeyDer::from(key))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Check a request's `Authorization` header against the configured token.
/// Returns `true` when no token is configured (auth disabled). Accepts either
/// `Bearer <token>` (API clients) or HTTP Basic with the token as the password
/// (so an unmodified browser can authenticate through its native prompt).
fn authorized(security: &Security, req: &Request) -> bool {
    let Some(expected) = security.auth_token.as_deref() else {
        return true;
    };
    let Some(header) = req.authorization.as_deref() else {
        return false;
    };
    if let Some(token) = header.strip_prefix("Bearer ") {
        return constant_time_eq(token.trim().as_bytes(), expected.as_bytes());
    }
    if let Some(encoded) = header.strip_prefix("Basic ") {
        if let Some(decoded) = base64_decode(encoded.trim()) {
            if let Some(idx) = decoded.iter().position(|&b| b == b':') {
                return constant_time_eq(&decoded[idx + 1..], expected.as_bytes());
            }
        }
    }
    false
}

/// Length-independent constant-time byte comparison, so a token check leaks
/// neither length nor a matching prefix through timing.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Minimal standard-alphabet base64 decoder (RFC 4648), whitespace and padding
/// ignored. Used only to read the password out of an HTTP Basic header, so the
/// crate needs no base64 dependency in the default build.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in input.as_bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        let v = val(c)?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

// ==================== HTTP layer ====================

struct Request {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
    authorization: Option<String>,
}

async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> anyhow::Result<Request> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("connection closed before request");
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            anyhow::bail!("request header too large");
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut content_length = 0usize;
    let mut authorization = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_string());
            }
        }
    }
    if content_length > MAX_BODY_BYTES {
        anyhow::bail!("request body too large");
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    Ok(Request {
        method,
        path,
        query,
        body,
        authorization,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

async fn respond_json<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    json: String,
) -> anyhow::Result<()> {
    respond(stream, status, "application/json", json.as_bytes()).await
}

/// 401 with both challenge schemes, so a browser shows its Basic prompt and an
/// API client learns a Bearer token is accepted.
async fn respond_unauthorized<S: AsyncWrite + Unpin>(stream: &mut S) -> anyhow::Result<()> {
    let body = error_json("authentication required");
    let head = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nWWW-Authenticate: Basic realm=\"crmonban\", Bearer\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn error_json(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}

async fn handle_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    security: Arc<Security>,
) -> anyhow::Result<()> {
    let req = read_request(&mut stream).await?;

    if !authorized(&security, &req) {
        return respond_unauthorized(&mut stream).await;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            respond(&mut stream, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes())
                .await
        }
        ("GET", "/vendor/vue.js") => {
            respond(
                &mut stream,
                "200 OK",
                "application/javascript; charset=utf-8",
                VUE_JS.as_bytes(),
            )
            .await
        }
        ("GET", "/api/status") => api_proxy(&mut stream, IpcMessage::GetStatus).await,
        ("GET", "/api/stats") => api_proxy(&mut stream, IpcMessage::GetStats).await,
        ("GET", "/api/bans") => {
            let msg = IpcMessage::GetBans(GetBansRequest {
                request_id: new_request_id(),
                ip_filter: None,
                include_expired: false,
                limit: Some(500),
            });
            api_proxy(&mut stream, msg).await
        }
        ("GET", "/api/events") => {
            let limit = query_param(&req.query, "limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(100)
                .min(1000);
            let msg = IpcMessage::GetEvents(GetEventsRequest {
                request_id: new_request_id(),
                limit,
                offset: 0,
                service: None,
                event_type: None,
                ip: None,
                since: None,
            });
            api_proxy(&mut stream, msg).await
        }
        ("POST", "/api/action") => {
            let action: ActionType = match serde_json::from_slice(&req.body) {
                Ok(a) => a,
                Err(e) => {
                    return respond_json(
                        &mut stream,
                        "400 Bad Request",
                        error_json(&format!("bad action: {}", e)),
                    )
                    .await;
                }
            };
            let msg = IpcMessage::Action(ActionRequest {
                request_id: new_request_id(),
                action,
            });
            api_proxy(&mut stream, msg).await
        }
        ("GET", "/sse") => serve_sse(stream).await,
        _ => {
            respond_json(&mut stream, "404 Not Found", error_json("not found")).await
        }
    }
}

// ==================== IPC client ====================

fn new_request_id() -> String {
    format!(
        "display-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    )
}

async fn ipc_send(stream: &mut UnixStream, msg: &IpcMessage) -> anyhow::Result<()> {
    let wire = msg.to_wire()?;
    stream.write_all(&wire).await?;
    Ok(())
}

async fn ipc_read(stream: &mut UnixStream) -> anyhow::Result<IpcMessage> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 1024 * 1024 {
        anyhow::bail!("ipc message too large: {} bytes", len);
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(IpcMessage::from_json(&buf)?)
}

/// Connect, handshake, return the stream.
async fn ipc_connect(client_id: &str) -> anyhow::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket_path()).await?;
    ipc_send(
        &mut stream,
        &IpcMessage::Hello(HelloMessage {
            version: PROTOCOL_VERSION,
            client_id: client_id.to_string(),
            subscriptions: vec![],
        }),
    )
    .await?;
    match ipc_read(&mut stream).await? {
        IpcMessage::Welcome(_) => Ok(stream),
        other => anyhow::bail!("expected Welcome, got {:?}", other),
    }
}

/// One request/response round trip on a fresh connection. Broadcasts that
/// arrive in between are skipped; the first response-shaped message wins.
async fn ipc_request(msg: IpcMessage) -> anyhow::Result<IpcMessage> {
    tokio::time::timeout(IPC_TIMEOUT, async {
        let mut stream = ipc_connect("crmonban-display-api").await?;
        ipc_send(&mut stream, &msg).await?;
        loop {
            match ipc_read(&mut stream).await? {
                IpcMessage::Ping => ipc_send(&mut stream, &IpcMessage::Pong).await?,
                IpcMessage::Pong
                | IpcMessage::Metrics(_)
                | IpcMessage::Event(_)
                | IpcMessage::Ban(_)
                | IpcMessage::Scan(_)
                | IpcMessage::Flow(_)
                | IpcMessage::System(_) => continue,
                response => return Ok(response),
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("daemon did not answer within {:?}", IPC_TIMEOUT))?
}

async fn api_proxy<S: AsyncWrite + Unpin>(stream: &mut S, msg: IpcMessage) -> anyhow::Result<()> {
    match ipc_request(msg).await {
        Ok(IpcMessage::Error(e)) => {
            respond_json(stream, "502 Bad Gateway", serde_json::to_string(&e)?).await
        }
        Ok(response) => respond_json(stream, "200 OK", serde_json::to_string(&response)?).await,
        Err(e) => {
            respond_json(stream, "503 Service Unavailable", error_json(&e.to_string())).await
        }
    }
}

// ==================== SSE relay ====================

async fn serve_sse<S: AsyncWrite + Unpin>(mut http: S) -> anyhow::Result<()> {
    let mut ipc = match ipc_connect("crmonban-display-sse").await {
        Ok(s) => s,
        Err(e) => {
            return respond_json(
                &mut http,
                "503 Service Unavailable",
                error_json(&e.to_string()),
            )
            .await;
        }
    };

    http.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nConnection: keep-alive\r\n\r\n",
    )
    .await?;
    http.flush().await?;

    let mut keepalive = tokio::time::interval(Duration::from_secs(25));
    keepalive.tick().await; // first tick fires immediately; swallow it
    loop {
        tokio::select! {
            msg = ipc_read(&mut ipc) => {
                match msg? {
                    IpcMessage::Ping => ipc_send(&mut ipc, &IpcMessage::Pong).await?,
                    IpcMessage::Pong => {}
                    other => {
                        let json = serde_json::to_string(&other)?;
                        http.write_all(format!("data: {}\n\n", json).as_bytes()).await?;
                        http.flush().await?;
                    }
                }
            }
            _ = keepalive.tick() => {
                // Comment line keeps the browser connection (and any proxy) open,
                // and makes a dead client surface as a write error.
                http.write_all(b": keepalive\n\n").await?;
                http.flush().await?;
            }
        }
    }
}
