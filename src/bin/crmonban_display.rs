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
//! The HTTP layer is hand-rolled on tokio so the crate gains no dependencies
//! (VM builds are offline). It serves one embedded HTML page and a small JSON
//! API; it binds loopback by default — expose it deliberately (reverse proxy,
//! incus proxy device) if it must be reachable from elsewhere.
//!
//! Environment (set by the daemon's DisplayProcess::spawn):
//!   CRMONBAN_SOCKET  daemon event socket (default /run/crmonban/events.sock)
//!   CRMONBAN_PORT    HTTP port (default 3001)
//!   CRMONBAN_BIND    bind address (default 127.0.0.1)

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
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

    let listener = TcpListener::bind(&addr).await?;
    info!(
        "crmonban-display serving http://{} (daemon socket {})",
        addr,
        socket_path()
    );

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                warn!("accept failed: {}", e);
                continue;
            }
        };
        tokio::spawn(async move {
            if let Err(e) = handle_http(stream).await {
                // Browsers abort connections constantly; keep it quiet.
                tracing::debug!("http connection {} ended: {}", peer, e);
            }
        });
    }
}

// ==================== HTTP layer ====================

struct Request {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
}

async fn read_request(stream: &mut TcpStream) -> anyhow::Result<Request> {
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
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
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

async fn respond(
    stream: &mut TcpStream,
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

async fn respond_json(stream: &mut TcpStream, status: &str, json: String) -> anyhow::Result<()> {
    respond(stream, status, "application/json", json.as_bytes()).await
}

fn error_json(msg: &str) -> String {
    serde_json::json!({ "error": msg }).to_string()
}

async fn handle_http(mut stream: TcpStream) -> anyhow::Result<()> {
    let req = read_request(&mut stream).await?;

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

async fn api_proxy(stream: &mut TcpStream, msg: IpcMessage) -> anyhow::Result<()> {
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

async fn serve_sse(mut http: TcpStream) -> anyhow::Result<()> {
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
