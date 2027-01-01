use crate::guide::build_guide_payload;
use crate::mcp::{build_mcp_info, handle_jsonrpc, invoke_tool, JsonRpcRequest, McpHub, MCP_PROTOCOL_VERSION};
use crate::sandbox::{CreateSandboxReq, SandboxManager, SandboxSendReq, UpdateSandboxConfigReq, SANDBOX_TOKEN_PREFIX};
use crate::worker::{validate_production_webhook_url, Corner4CommitReport, ProductionWorker};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use chrono::Utc;
use futures::stream::{self, Stream, StreamExt, TryStreamExt};
use futures::FutureExt;
use nordgrid_as2::As2Engine;
use nordgrid_core::db::Database;
use nordgrid_core::edi::{generate_edifact_contrl, Document};
use nordgrid_core::ip_filter::{normalize_ip, validate_allowlist};
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::{
    CertificateRecord, DeliverySettings, Direction, ListenerStatus, MessageFilter, MessageRecord,
    PartnerConnection, PlatformInfo, Protocol,
};
use nordgrid_core::offload::{large_document, off_workers};
use nordgrid_core::openas2_migrate::parse_openas2_xml;
use nordgrid_core::vault::WormVault;
use nordgrid_crypto::certs::{
    generate_ssh_ed25519, generate_x509_ecdsa, generate_x509_rsa, parse_ssh_public_key,
    parse_x509_pem,
};
use nordgrid_oftp2::Oftp2Engine;
use nordgrid_sftp::SftpEngine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{SemaphorePermit, watch};
use tower_http::compression::predicate::{Predicate, SizeAbove};
use tower_http::compression::{CompressionLayer, CompressionLevel};
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

const DASHBOARD_HTML: &str = include_str!("../ui/index.html");
const SESSION_COOKIE_NAME: &str = "nordgrid_session";
const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_SESSIONS: usize = 256;
const LOGIN_MAX_FAILURES: usize = 10;
const LOGIN_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_LOCKOUT: Duration = Duration::from_secs(900);

const LOGIN_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NORDGRID — Sign In</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0d1015; color:#eef2f7; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Inter",system-ui,sans-serif; }
  .card { width:min(420px,92vw); background:#141922; border:1px solid #263042; border-radius:12px; padding:28px; box-shadow:0 20px 60px rgba(0,0,0,.45); }
  .kicker { font:600 11px/1 ui-monospace,SFMono-Regular,Menlo,monospace; letter-spacing:.12em; text-transform:uppercase; color:#7aa2f7; margin-bottom:8px; }
  h1 { margin:0 0 8px; font-size:22px; font-weight:600; }
  p { margin:0 0 18px; color:#9aa6ba; font-size:13px; }
  label { display:block; font-size:12px; color:#c6d0e0; margin-bottom:6px; font-weight:500; }
  input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #2e3b52; background:#0c1017; color:#fff; font:13px ui-monospace,SFMono-Regular,Menlo,monospace; }
  input:focus { outline:none; border-color:#7aa2f7; }
  button { margin-top:14px; width:100%; padding:10px 14px; border:0; border-radius:8px; background:#3b82f6; color:#fff; font-weight:600; cursor:pointer; }
  button:hover { background:#2563eb; }
  .err { margin-top:12px; color:#f87171; font-size:12.5px; min-height:18px; }
</style></head>
<body><form class="card" id="f">
  <div class="kicker">NORDGRID MANAGEMENT</div>
  <h1>Sign in to Gateway</h1>
  <p>Enter your configured API token (<code style="font-family:monospace">--api-token</code> / <code style="font-family:monospace">NORDGRID_API_TOKEN</code>).</p>
  <label for="tok">API Token</label>
  <input id="tok" type="password" autocomplete="current-password" placeholder="Paste API token…" required autofocus />
  <button type="submit">Unlock Dashboard</button>
  <div class="err" id="err"></div>
</form>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const err = document.getElementById('err');
  err.textContent = '';
  const token = document.getElementById('tok').value.trim();
  try {
    const r = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token })
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { err.textContent = d.error || ('HTTP ' + r.status); return; }
    location.replace('/');
  } catch (ex) {
    err.textContent = ex.message || 'Network error';
  }
});
</script></body></html>"#;

fn ct_eq_token(expected: &str, candidate: &str) -> bool {
    if expected.is_empty() || candidate.is_empty() {
        return false;
    }
    // Hash both inputs first so constant-time comparison does not leak token length.
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(candidate.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && expected.len() == candidate.len()
}

pub(crate) fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        if let Ok(s) = val.to_str() {
            for part in s.split(';') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=') {
                    if k.trim() == name {
                        let v = v.trim();
                        if !v.is_empty() {
                            return Some(v);
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let tok = token.trim();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

#[derive(Clone, Default)]
pub struct ManagementAuth {
    token: Option<Arc<String>>,
    sessions: Arc<Mutex<HashMap<String, Instant>>>,
    login_failures: Arc<Mutex<HashMap<IpAddr, VecDeque<Instant>>>>,
    login_lockouts: Arc<Mutex<HashMap<IpAddr, Instant>>>,
    /// Single sign-on from the control plane; None on a self-hosted gateway.
    pub sso: Option<Arc<crate::fleet::SsoAuth>>,
}

impl ManagementAuth {
    pub fn disabled() -> Self {
        Self::default()
    }

    pub fn from_optional_token(token: Option<String>) -> Self {
        let cleaned = token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
        Self {
            token: cleaned.map(Arc::new),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            login_failures: Arc::new(Mutex::new(HashMap::new())),
            login_lockouts: Arc::new(Mutex::new(HashMap::new())),
            sso: None,
        }
    }

    pub fn with_sso(mut self, sso: Option<Arc<crate::fleet::SsoAuth>>) -> Self {
        self.sso = sso;
        self
    }

    /// Returns `Some(remaining_secs)` if this client IP is currently locked out from `/api/auth/login`.
    pub fn check_login_lockout(&self, ip: IpAddr) -> Option<u64> {
        let norm = normalize_ip(ip);
        let now = Instant::now();
        let mut locks = self.login_lockouts.lock().unwrap_or_else(|e| e.into_inner());
        locks.retain(|_, exp| *exp > now);
        locks.get(&norm).map(|exp| exp.saturating_duration_since(now).as_secs().max(1))
    }

    /// Records a failed login or invalid Bearer attempt for `ip`; prunes stale entries and returns
    /// `Some(lockout_secs)` if threshold reached.
    pub fn record_login_failure(&self, ip: IpAddr) -> Option<u64> {
        let norm = normalize_ip(ip);
        let now = Instant::now();
        let mut fails = self.login_failures.lock().unwrap_or_else(|e| e.into_inner());
        fails.retain(|_, q| {
            while q.front().map(|t| now.saturating_duration_since(*t) > LOGIN_WINDOW).unwrap_or(false) {
                q.pop_front();
            }
            !q.is_empty()
        });
        let q = fails.entry(norm).or_default();
        q.push_back(now);
        if q.len() >= LOGIN_MAX_FAILURES {
            q.clear();
            let mut locks = self.login_lockouts.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, exp| *exp > now);
            locks.insert(norm, now + LOGIN_LOCKOUT);
            return Some(LOGIN_LOCKOUT.as_secs());
        }
        None
    }

    pub fn clear_login_failures(&self, ip: IpAddr) {
        let norm = normalize_ip(ip);
        self.login_failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&norm);
        self.login_lockouts.lock().unwrap_or_else(|e| e.into_inner()).remove(&norm);
    }

    pub fn is_enabled(&self) -> bool {
        self.token.is_some()
    }

    pub fn verify_token(&self, candidate: &str) -> bool {
        match &self.token {
            None => true,
            Some(expected) => ct_eq_token(expected, candidate),
        }
    }

    pub fn issue_session(&self) -> String {
        let sid = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let now = Instant::now();
        if let Ok(mut map) = self.sessions.lock() {
            map.retain(|_, exp| *exp > now);
            while map.len() >= MAX_SESSIONS {
                if let Some(oldest) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k.clone()) {
                    map.remove(&oldest);
                } else {
                    break;
                }
            }
            map.insert(sid.clone(), now + SESSION_TTL);
        }
        sid
    }

    pub fn verify_session(&self, sid: &str) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let now = Instant::now();
        if let Ok(mut map) = self.sessions.lock() {
            map.retain(|_, exp| *exp > now);
            if let Some(exp) = map.get_mut(sid) {
                if *exp > now {
                    *exp = now + SESSION_TTL;
                    return true;
                }
            }
        }
        false
    }

    pub fn revoke_session(&self, sid: &str) {
        if let Ok(mut map) = self.sessions.lock() {
            map.remove(sid);
        }
    }

    pub fn authorize_headers(&self, headers: &HeaderMap) -> bool {
        self.authorize_token_headers(headers) || self.sso_session(headers).is_some()
    }

    pub fn sso_session(&self, headers: &HeaderMap) -> Option<crate::fleet::SsoSession> {
        self.sso.as_ref()?.session(headers)
    }

    /// API token or dashboard session, which always carry full access.
    pub fn authorize_token_headers(&self, headers: &HeaderMap) -> bool {
        if !self.is_enabled() {
            return true;
        }
        if let Some(tok) = extract_bearer(headers) {
            if self.verify_token(tok) {
                return true;
            }
        }
        if let Some(sid) = extract_cookie(headers, SESSION_COOKIE_NAME) {
            if self.verify_session(sid) {
                return true;
            }
        }
        false
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub vault: WormVault,
    pub logs: LogHub,
    pub as2: Arc<As2Engine>,
    pub sftp: Arc<SftpEngine>,
    pub oftp2: Arc<Oftp2Engine>,
    pub mcp: Arc<McpHub>,
    pub sandboxes: SandboxManager,
    pub worker: Option<ProductionWorker>,
    pub listeners: Vec<ListenerStatus>,
    pub data_dir: PathBuf,
    pub started_at: Instant,
    pub auth: ManagementAuth,
    pub trust_proxy: bool,
    pub public_base_url: Option<String>,
    pub shutdown_rx: watch::Receiver<bool>,
}

fn is_trusted_proxy_peer(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Resolves real client source IP. Only honors `X-Forwarded-For` (rightmost entry across ALL headers)
/// / `X-Real-IP` when `--trust-proxy` is explicitly enabled AND the immediate TCP peer is a trusted
/// loopback or RFC 1918 / IPv6 ULA reverse-proxy address (e.g. Caddy on host loopback or Docker bridge).
pub fn resolve_client_ip(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trust_proxy: bool,
) -> Option<IpAddr> {
    let peer_is_trusted_proxy = peer.map_or(false, |a| is_trusted_proxy_peer(a.ip()));
    if trust_proxy && peer_is_trusted_proxy {
        for val in headers.get_all("x-forwarded-for").iter().rev() {
            if let Ok(xff) = val.to_str() {
                if let Some(ip) = xff
                    .rsplit(',')
                    .filter_map(|part| part.trim().parse::<IpAddr>().ok())
                    .next()
                {
                    return Some(normalize_ip(ip));
                }
            }
        }
        if let Some(xri) = headers
            .get_all("x-real-ip")
            .iter()
            .rev()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .next()
        {
            return Some(normalize_ip(xri));
        }
    }
    peer.map(|a| normalize_ip(a.ip()))
}

async fn require_management_auth(
    State(st): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let client_ip = resolve_client_ip(peer, req.headers(), st.trust_proxy);
    let has_bearer = extract_bearer(req.headers()).is_some();

    if st.auth.is_enabled() && has_bearer {
        if let Some(ip) = client_ip {
            if let Some(rem) = st.auth.check_login_lockout(ip) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(serde_json::json!({
                        "error": format!("Too many invalid authentication attempts. Try again in {}s.", rem)
                    })),
                )
                    .into_response();
            }
        }
    }

    if st.auth.authorize_token_headers(req.headers()) {
        if let Some(ip) = client_ip {
            if has_bearer {
                st.auth.clear_login_failures(ip);
            }
        }
        return next.run(req).await;
    }
    if let Some(session) = st.auth.sso_session(req.headers()) {
        let (method, path) = (req.method().clone(), req.uri().path().to_string());
        let resp = if crate::fleet::role_allows(&session, &method) {
            next.run(req).await
        } else {
            crate::fleet::forbidden()
        };
        crate::fleet::audit(&st, &session, &method, &path, resp.status());
        return resp;
    }

    if st.auth.is_enabled() && has_bearer {
        if let Some(ip) = client_ip {
            if let Some(lock_secs) = st.auth.record_login_failure(ip) {
                st.logs.warn(
                    "SECURITY",
                    "nordgrid::auth",
                    None,
                    format!("Locked out Bearer token auth from {} for {}s after repeated failures", ip, lock_secs),
                );
            }
        }
    }
    let is_mcp = req.uri().path() == "/mcp";
    let body = if is_mcp {
        Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {
                "code": -32001,
                "message": "Unauthorized: provide Authorization: Bearer <NORDGRID_API_TOKEN>"
            }
        }))
    } else {
        Json(serde_json::json!({
            "error": "Authentication required. Provide Authorization: Bearer <token> or sign in via /api/auth/login."
        }))
    };
    let mut resp = (StatusCode::UNAUTHORIZED, body).into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"NORDGRID\""),
    );
    resp
}

/// Lets a customer's system send into its own sandbox with that sandbox's token. Anyone else needs management access.
async fn require_sandbox_auth(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let token = extract_bearer(req.headers()).filter(|t| t.starts_with(SANDBOX_TOKEN_PREFIX));
    match token {
        Some(token) if st.sandboxes.get(&slug).is_some_and(|s| s.verify_api_token(token)) => next.run(req).await,
        Some(_) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "This token is not for this sandbox" })),
        )
            .into_response(),
        None => require_management_auth(State(st), req, next).await,
    }
}

/// Set on a response that may hold a partner's credentials. Compressing those beside text a partner
/// can choose would let the compressed size give them away (BREACH).
#[derive(Clone)]
struct MayHoldSecret;

fn may_hold_secret(m: &MessageRecord) -> bool {
    let url_with_secret = |v: &str| v.contains("://") && v.contains(['?', '@']);
    m.headers.iter().any(|(name, value)| {
        let name = name.to_ascii_lowercase();
        ["auth", "cookie", "key", "token", "secret", "passw", "signature"].iter().any(|w| name.contains(w)) || url_with_secret(value)
    }) || m.metadata["endpoint"].as_str().is_some_and(url_with_secret)
        || m.error_message.as_deref().is_some_and(url_with_secret)
}

fn holds_no_secret(_: StatusCode, _: Version, _: &HeaderMap, extensions: &Extensions) -> bool {
    extensions.get::<MayHoldSecret>().is_none()
}

/// Gzip and 304 answers for the page and the lists the dashboard keeps reloading. Add a route only if its
/// body can never hold a token or password, and never a stream or a document.
fn reloaded(routes: Router<AppState>) -> Router<AppState> {
    let gzip = CompressionLayer::new()
        .quality(CompressionLevel::Precise(5))
        .compress_when(SizeAbove::new(1024).and(holds_no_secret));
    routes.route_layer(middleware::from_fn(revalidate)).route_layer(gzip)
}

/// Lets a browser keep its copy of an answer and get an empty 304 while nothing changed. It must ask every
/// time, and the sign-in check runs before this. Clients that send no Accept-Encoding are left alone.
async fn revalidate(req: Request<Body>, next: Next) -> Response {
    if req.method() != Method::GET || !req.headers().contains_key(header::ACCEPT_ENCODING) {
        return next.run(req).await;
    }
    let known = req.headers().get(header::IF_NONE_MATCH).cloned();
    let resp = next.run(req).await;
    if resp.status() != StatusCode::OK {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(b) => b,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    // Weak, because the gzipped and the plain answer share it. ring, because sha2 is slow on ARM servers.
    let etag = format!("W/\"{}\"", hex::encode(&ring::digest::digest(&ring::digest::SHA256, &body).as_ref()[..16]));
    let unchanged = known
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
    if let Ok(v) = HeaderValue::from_str(&etag) {
        parts.headers.insert(header::ETAG, v);
    }
    parts.headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    parts.headers.insert(header::VARY, HeaderValue::from_static("accept-encoding, authorization, cookie"));
    if unchanged {
        parts.status = StatusCode::NOT_MODIFIED;
        parts.headers.remove(header::CONTENT_TYPE);
        parts.headers.remove(header::CONTENT_LENGTH);
        return Response::from_parts(parts, Body::empty());
    }
    Response::from_parts(parts, Body::from(body))
}

pub fn build_router(state: AppState) -> Router {
    let page = reloaded(Router::new().route("/", get(serve_ui)));
    let lists = reloaded(
        Router::new()
            .route("/api/messages", get(api_list_messages))
            .route("/api/connections", get(api_list_connections))
            .route("/api/certificates", get(api_list_certs))
            .route("/api/security/sftp-allowlist", get(api_get_sftp_allowlist)),
    );

    let protected = Router::new()
        // Built-in Guardrailed AI MCP Server (Streamable HTTP JSON-RPC 2.0)
        .route("/mcp", get(mcp_discovery).post(mcp_http_rpc))
        // Per-Customer Sandbox Management & End-to-End Flow Runner API
        .route("/api/sandboxes", get(api_list_sandboxes).post(api_create_sandbox))
        .route("/api/sandboxes/{slug}", get(api_get_sandbox).delete(api_delete_sandbox))
        .route("/api/sandboxes/{slug}/config", put(api_update_sandbox_config))
        .route("/api/sandboxes/{slug}/simulate-inbound", post(api_sandbox_simulate_inbound))
        .route("/api/sandboxes/{slug}/test-replay", post(api_sandbox_test_replay))
        .route("/api/sandboxes/{slug}/run-suite", post(api_sandbox_run_suite))
        .route("/api/sandboxes/{slug}/messages/{side}/{id}", get(api_sandbox_get_message))
        .route("/api/sandboxes/{slug}/messages/{side}/{id}/evidence", get(api_sandbox_download_evidence))
        .route("/api/sandboxes/{slug}/exchange-sheet", get(api_sandbox_exchange_sheet))
        .route("/api/sandboxes/{slug}/logs", get(api_sandbox_logs))
        .route("/api/sandboxes/{slug}/reset", post(api_sandbox_reset))
        .route("/api/sandboxes/{slug}/promote", post(api_sandbox_promote))
        // Stats, Setup Guides, MCP Cockpit & SFTP Hardening
        .route("/api/stats", get(api_stats))
        .route("/api/fleet/summary", get(crate::fleet::api_summary))
        .route("/api/guide", get(api_guide))
        .route("/api/mcp/info", get(api_mcp_info))
        .route("/api/mcp/try", post(api_mcp_try))
        .route("/api/security/sftp-allowlist", put(api_put_sftp_allowlist))
        .route("/api/security/sftp-bans/{ip}", delete(api_unban_sftp_ip))
        .route("/api/security/firewall-export", get(api_firewall_export))
        // Messages, Raw Payload, Corner-4 Deliveries & Durable Retry Queue
        .route("/api/messages/send", post(api_send_message))
        .route("/api/messages/{id}", get(api_get_message))
        .route("/api/messages/{id}/payload", get(api_download_payload))
        .route("/api/messages/{id}/replay", post(api_replay_message))
        .route("/api/messages/{id}/redeliver", post(api_redeliver_message))
        .route("/api/messages/{id}/evidence", get(api_download_evidence))
        .route("/api/deliveries", get(api_list_deliveries))
        .route("/api/jobs", get(api_list_jobs))
        .route("/api/jobs/{id}/retry", post(api_retry_job))
        .route("/api/settings/delivery", get(api_get_delivery_settings).put(api_put_delivery_settings))
        // Prometheus Metrics (protected by management auth)
        .route("/metrics", get(api_metrics))
        // Connections
        .route("/api/connections", post(api_create_connection))
        .route("/api/connections/{id}", put(api_update_connection).delete(api_delete_connection))
        .route("/api/connections/{id}/exchange-sheet", get(api_exchange_sheet))
        .route("/api/connections/{id}/test", post(api_test_connection))
        // Certificates & SSH Keys
        .route("/api/certificates/generate", post(api_generate_cert))
        .route("/api/certificates/import", post(api_import_cert))
        .route("/api/certificates/{alias}", delete(api_delete_cert))
        .route("/api/certificates/{alias}/download", get(api_download_cert))
        // OpenAS2 Migration
        .route("/api/migrate/openas2", post(api_migrate_openas2))
        // Structured Logs & Real-time SSE
        .route("/api/logs", get(api_list_logs))
        .route("/api/logs/stream", get(api_logs_sse))
        .merge(lists)
        .route_layer(middleware::from_fn_with_state(state.clone(), require_management_auth));

    Router::new()
        // Embedded Cross-Platform Production Dashboard UI (gates behind login page when auth is enabled)
        .merge(page)
        // Health, Liveness, Readiness & Authentication endpoints
        .route("/readyz", get(api_readyz))
        .route("/api/health", get(api_health))
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/auth/sso", post(crate::fleet::api_sso_login))
        // Protocol AS2 endpoints (cryptographically authenticated by CMS / AS2 partner rules)
        .route("/as2", post(as2_inbound))
        .route("/as2/mdn", post(as2_async_mdn))
        // Per-Customer Isolated Sandbox AS2 & HMAC Webhook Sink endpoints
        .route("/sandbox/{slug}/{side}/as2", post(sandbox_as2_inbound))
        .route("/sandbox/{slug}/{side}/as2/mdn", post(sandbox_as2_async_mdn))
        .route("/api/sandboxes/{slug}/webhook-sink", post(api_sandbox_webhook_sink))
        .route(
            "/api/sandboxes/{slug}/send",
            post(api_sandbox_send).route_layer(middleware::from_fn_with_state(state.clone(), require_sandbox_auth)),
        )
        .merge(protected)
        .layer(middleware::from_fn(run_off_workers))
        .route("/healthz", get(api_healthz))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(RequestBodyLimitLayer::new(64 * 1024 * 1024)) // Hard 64 MiB body ceiling (fixes OpenAS2 2 GiB OOM!)
        .with_state(state)
}

pub fn build_as2_router(state: AppState) -> Router {
    Router::new()
        .route("/", post(as2_inbound))
        .route("/as2", post(as2_inbound))
        .route("/as2/mdn", post(as2_async_mdn))
        .route("/sandbox/{slug}/{side}/as2", post(sandbox_as2_inbound))
        .route("/sandbox/{slug}/{side}/as2/mdn", post(sandbox_as2_async_mdn))
        .route("/health", get(api_health))
        .layer(middleware::from_fn(run_off_workers))
        .route("/healthz", get(api_healthz))
        .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
        .layer(RequestBodyLimitLayer::new(64 * 1024 * 1024))
        .with_state(state)
}

/// Handlers use the database, crypto and files directly, which must not hold up other requests.
async fn run_off_workers(req: Request<Body>, next: Next) -> Response {
    off_workers(next.run(req)).await
}

async fn serve_ui(State(st): State<AppState>, headers: HeaderMap) -> Html<&'static str> {
    if st.auth.is_enabled() && !st.auth.authorize_headers(&headers) {
        Html(LOGIN_HTML)
    } else {
        Html(DASHBOARD_HTML)
    }
}

async fn api_auth_status(State(st): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    Json(serde_json::json!({
        "auth_required": st.auth.is_enabled(),
        "authenticated": st.auth.authorize_headers(&headers),
    }))
}

#[derive(Deserialize)]
struct AuthLoginReq {
    token: String,
}

async fn api_auth_login(
    State(st): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    Json(req): Json<AuthLoginReq>,
) -> Response {
    if !st.auth.is_enabled() {
        return Json(serde_json::json!({ "authenticated": true, "auth_required": false })).into_response();
    }
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let client_ip = resolve_client_ip(peer, &headers, st.trust_proxy);
    if let Some(ip) = client_ip {
        if let Some(rem) = st.auth.check_login_lockout(ip) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": format!("Too many failed login attempts. Try again in {}s.", rem)
                })),
            )
                .into_response();
        }
    }
    if !st.auth.verify_token(req.token.trim()) {
        if let Some(ip) = client_ip {
            if let Some(lock_secs) = st.auth.record_login_failure(ip) {
                st.logs.warn(
                    "SECURITY",
                    "nordgrid::auth",
                    None,
                    format!("Locked out management login from {} for {}s after repeated failures", ip, lock_secs),
                );
            }
        }
        st.logs.warn("SECURITY", "nordgrid::auth", None, format!("Failed management API login attempt from {:?}", client_ip));
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Invalid API token" })),
        )
            .into_response();
    }
    if let Some(ip) = client_ip {
        st.auth.clear_login_failures(ip);
    }
    let sid = st.auth.issue_session();
    let is_https = (st.trust_proxy
        && headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("https"))
            .unwrap_or(false))
        || st
            .public_base_url
            .as_deref()
            .map(|u| u.starts_with("https://"))
            .unwrap_or(false);
    let secure_attr = if is_https { "; Secure" } else { "" };
    let cookie = format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        SESSION_COOKIE_NAME,
        sid,
        SESSION_TTL.as_secs(),
        secure_attr
    );
    let mut resp = Json(serde_json::json!({ "authenticated": true, "auth_required": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    st.logs.info("SECURITY", "nordgrid::auth", None, "Management dashboard session authenticated");
    resp
}

async fn api_auth_logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(sid) = extract_cookie(&headers, SESSION_COOKIE_NAME) {
        st.auth.revoke_session(sid);
    }
    if let Some(sso) = &st.auth.sso {
        sso.revoke(&headers);
    }
    let mut resp = Json(serde_json::json!({ "authenticated": false })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static("nordgrid_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    resp
}

async fn api_guide(State(st): State<AppState>) -> impl IntoResponse {
    Json(build_guide_payload(&st.db, st.mcp.call_count()))
}

async fn api_mcp_info(State(st): State<AppState>) -> impl IntoResponse {
    Json(build_mcp_info(&st))
}

#[derive(Deserialize)]
struct McpTryReq {
    tool: String,
    #[serde(default)]
    arguments: serde_json::Value,
}

async fn api_mcp_try(State(st): State<AppState>, Json(req): Json<McpTryReq>) -> impl IntoResponse {
    let outcome = invoke_tool(&st, &req.tool, req.arguments).await;
    Json(serde_json::json!({
        "ok": outcome.ok,
        "mode": outcome.mode,
        "duration_ms": outcome.duration_ms,
        "result": outcome.payload
    }))
}

async fn mcp_discovery(State(st): State<AppState>) -> impl IntoResponse {
    let mut resp = Json(build_mcp_info(&st)).into_response();
    resp.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static(MCP_PROTOCOL_VERSION),
    );
    resp
}

async fn mcp_http_rpc(State(st): State<AppState>, body: axum::body::Bytes) -> Response {
    let parsed: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Invalid JSON-RPC payload: {}", e) }
                })),
            )
                .into_response();
        }
    };

    let mut resp = if let Some(arr) = parsed.as_array() {
        let mut results = Vec::new();
        for item in arr {
            if let Ok(req) = serde_json::from_value::<JsonRpcRequest>(item.clone()) {
                if let Some(r) = handle_jsonrpc(&st, req).await {
                    results.push(r);
                }
            }
        }
        if results.is_empty() {
            StatusCode::ACCEPTED.into_response()
        } else {
            Json(serde_json::Value::Array(results)).into_response()
        }
    } else {
        match serde_json::from_value::<JsonRpcRequest>(parsed) {
            Ok(req) => match handle_jsonrpc(&st, req).await {
                Some(r) => Json(r).into_response(),
                None => StatusCode::ACCEPTED.into_response(),
            },
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": format!("Invalid Request: {}", e) }
                })),
            )
                .into_response(),
        }
    };
    resp.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static(MCP_PROTOCOL_VERSION),
    );
    resp
}

async fn as2_inbound(
    State(st): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let client_ip = resolve_client_ip(peer, &headers, st.trust_proxy);
    st.as2.handle_inbound_with_peer(headers, body, client_ip).await
}

async fn as2_async_mdn(
    State(st): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let client_ip = resolve_client_ip(peer, &headers, st.trust_proxy);
    st.as2.handle_async_mdn_with_peer(headers, body, client_ip).await
}

async fn api_healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok" })))
}

/// What needs a person, although messages still flow. Shown in the dashboard and in `/readyz` after login.
fn problems(st: &AppState) -> Vec<String> {
    let mut all = st.sandboxes.problems();
    if st.db.secret_cleanup_pending() {
        all.push("Old unencrypted copies of secrets remain in the main database. Nordgrid tries again every 10 minutes.".into());
    }
    all
}

async fn api_readyz(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let db_ok = st.db.health_check().is_ok();
    let vault_ok = st.vault.health_check().is_ok();
    let ready = db_ok && vault_ok;
    let code = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    let authed = st.auth.authorize_headers(&headers);
    if authed {
        (
            code,
            Json(serde_json::json!({
                "status": if ready { "ready" } else { "degraded" },
                "checks": {
                    "sqlite": db_ok,
                    "worm_vault": vault_ok,
                    "encryption_at_rest": st.db.encryption_enabled(),
                    "problems": problems(&st),
                }
            })),
        )
            .into_response()
    } else {
        (code, Json(serde_json::json!({ "status": if ready { "ready" } else { "degraded" } }))).into_response()
    }
}

async fn api_metrics(State(st): State<AppState>) -> Response {
    let mut out = String::new();
    out.push_str("# HELP nordgrid_uptime_seconds Process uptime in seconds.\n");
    out.push_str("# TYPE nordgrid_uptime_seconds gauge\n");
    out.push_str(&format!("nordgrid_uptime_seconds {}\n", st.started_at.elapsed().as_secs()));

    out.push_str("# HELP nordgrid_encryption_at_rest_enabled 1 if AES-256-GCM at-rest key encryption is active.\n");
    out.push_str("# TYPE nordgrid_encryption_at_rest_enabled gauge\n");
    out.push_str(&format!("nordgrid_encryption_at_rest_enabled {}\n", if st.db.encryption_enabled() { 1 } else { 0 }));

    out.push_str("# HELP nordgrid_messages_total Total messages by protocol and status.\n");
    out.push_str("# TYPE nordgrid_messages_total gauge\n");
    let turn = STATS.lock().await;
    let counts = st.db.message_counts_by_protocol_status();
    drop(turn);
    if let Ok(rows) = counts {
        for (proto, status, count) in rows {
            out.push_str(&format!(
                "nordgrid_messages_total{{protocol=\"{}\",status=\"{}\"}} {}\n",
                proto, status, count
            ));
        }
    }

    out.push_str("# HELP nordgrid_deliveries_total Corner-4 deliveries by status.\n");
    out.push_str("# TYPE nordgrid_deliveries_total gauge\n");
    if let Ok(map) = st.db.delivery_counts() {
        for (status, count) in map {
            out.push_str(&format!("nordgrid_deliveries_total{{status=\"{}\"}} {}\n", status, count));
        }
    }

    out.push_str("# HELP nordgrid_jobs_total Background retry/delivery jobs by status.\n");
    out.push_str("# TYPE nordgrid_jobs_total gauge\n");
    if let Ok(map) = st.db.job_counts() {
        for (status, count) in map {
            out.push_str(&format!("nordgrid_jobs_total{{status=\"{}\"}} {}\n", status, count));
        }
    }

    let shield = st.sftp.shield.snapshot();
    out.push_str("# HELP nordgrid_sftp_active_bans Current active SFTP Fail2Ban IP bans.\n");
    out.push_str("# TYPE nordgrid_sftp_active_bans gauge\n");
    out.push_str(&format!("nordgrid_sftp_active_bans {}\n", shield.active_bans.len()));
    out.push_str("# HELP nordgrid_sftp_tcp_drops_total Total pre-handshake SFTP TCP drops.\n");
    out.push_str("# TYPE nordgrid_sftp_tcp_drops_total counter\n");
    out.push_str(&format!("nordgrid_sftp_tcp_drops_total {}\n", shield.total_tcp_drops));
    out.push_str("# HELP nordgrid_sftp_auth_failures_total Total SFTP auth failures.\n");
    out.push_str("# TYPE nordgrid_sftp_auth_failures_total counter\n");
    out.push_str(&format!("nordgrid_sftp_auth_failures_total {}\n", shield.total_auth_failures));

    if let Ok(certs) = st.db.list_certificates() {
        let exp30 = certs.iter().filter(|c| c.days_remaining.map_or(false, |d| d <= 30)).count();
        out.push_str("# HELP nordgrid_certificates_total Total certificates stored.\n");
        out.push_str("# TYPE nordgrid_certificates_total gauge\n");
        out.push_str(&format!("nordgrid_certificates_total {}\n", certs.len()));
        out.push_str("# HELP nordgrid_certificates_expiring_30d Certificates expiring within 30 days.\n");
        out.push_str("# TYPE nordgrid_certificates_expiring_30d gauge\n");
        out.push_str(&format!("nordgrid_certificates_expiring_30d {}\n", exp30));
    }

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

async fn api_health(State(st): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    let authed = st.auth.authorize_headers(&headers);
    if !authed {
        return Json(serde_json::json!({
            "status": "ok",
            "service": "nordgrid",
            "version": env!("CARGO_PKG_VERSION"),
            "auth_required": true,
            "authenticated": false,
        }));
    }
    Json(serde_json::json!({
        "status": "ok",
        "service": "nordgrid",
        "version": env!("CARGO_PKG_VERSION"),
        "auth_required": st.auth.is_enabled(),
        "authenticated": true,
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "uptime_secs": st.started_at.elapsed().as_secs(),
        "listeners": st.listeners,
    }))
}

/// The numbers count every message. Those who ask at the same time take turns, so that they do not use all the
/// connections for reads.
static STATS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn api_stats(State(st): State<AppState>) -> Response {
    let platform = PlatformInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        data_dir: st.data_dir.display().to_string(),
        uptime_secs: st.started_at.elapsed().as_secs(),
    };
    let _turn = STATS.lock().await;
    match st.db.stats(st.listeners.clone(), platform) {
        Ok(s) => {
            let mut answer = serde_json::json!(s);
            answer["problems"] = serde_json::json!(problems(&st));
            Json(answer).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// A search may read every message. Several at once slow each other down so much that all of them finish later
/// than when they take turns.
static SEARCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn search_turn(filter: &MessageFilter) -> Option<tokio::sync::MutexGuard<'static, ()>> {
    let search = [&filter.query, &filter.protocol, &filter.direction, &filter.status];
    if search.into_iter().flatten().any(|f| !f.is_empty()) { Some(SEARCH.lock().await) } else { None }
}

async fn api_list_messages(State(st): State<AppState>, Query(filter): Query<MessageFilter>) -> Response {
    let _turn = search_turn(&filter).await;
    match st.db.list_messages(&filter) {
        Ok(list) => {
            let secret = list.iter().any(may_hold_secret);
            let mut resp = Json(list).into_response();
            if secret {
                resp.extensions_mut().insert(MayHoldSecret);
            }
            resp
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_get_message(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    build_message_dossier_response(&st.db, &st.vault, &id).await
}

/// Opening a larger document than this makes the answer while it is sent. The decoded answer is
/// about ten times the document, so it must not stand in memory as a whole.
const ANSWER_IN_ONE_PIECE: usize = 1024 * 1024;
const ANSWER_CHUNK: usize = 64 * 1024;

async fn build_message_dossier_response(db: &Database, vault: &WormVault, id: &str) -> Response {
    let rec = match db.get_message(id) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "message not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let events = db.list_events(&rec.id).unwrap_or_default();

    let (files, _turn) = read_document(vault, rec.vault_dir.as_deref(), rec.payload_size, ["payload.bin", "signed_receipt.bin", "manifest.json"]).await;
    let (payload_bytes, receipt_bytes, manifest_val, document_error) = match files {
        Ok([p, r, m]) => (p, r, m.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()), None),
        Err(e) => (None, None, None, Some(format!("{e:#}"))),
    };

    let in_one_piece = payload_bytes.as_ref().is_none_or(|b| b.len() <= ANSWER_IN_ONE_PIECE);
    let document = payload_bytes.map(|b| Document::open(b.into(), &rec.content_type));
    // Stands where the document itself goes in the answer.
    let gap = Uuid::new_v4().to_string();
    let parsed_preview = document.as_ref().map(|d| {
        let p = &d.summary;
        let auto_contrl = if p.doc_format == "EDIFACT" {
            Some(generate_edifact_contrl(p))
        } else {
            None
        };
        let summary_text = p
            .summary_fields
            .iter()
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join(" · ");
        serde_json::json!({
            "doc_format": p.doc_format,
            "format": p.doc_format,
            "doc_type": p.doc_type,
            "doc_number": p.doc_number,
            "control_ref": p.control_ref,
            "sender_party": p.sender_party,
            "sender_id": p.sender_party,
            "receiver_party": p.receiver_party,
            "receiver_id": p.receiver_party,
            "currency": p.currency,
            "total_amount": p.total_amount,
            "line_count": p.line_count,
            "summary_fields": p.summary_fields,
            "summary": summary_text,
            "decoded_segments": gap,
            "formatted_text": gap,
            "auto_contrl": auto_contrl,
        })
    });
    let signed_receipt_text = receipt_bytes
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).to_string());

    let answer = serde_json::json!({
        "record": rec,
        "events": events,
        "parsed_preview": parsed_preview,
        "raw_payload_text": document.as_ref().map(|_| &gap),
        "signed_receipt_text": signed_receipt_text,
        "evidence_manifest": manifest_val,
        "document_error": document_error,
    });
    let Some(document) = document else { return Json(answer).into_response() };

    let body = fill_dossier(answer.to_string(), gap, document);
    let body = if in_one_piece {
        let Ok(whole) = body.try_concat().now_or_never().expect("filling in the answer never waits");
        Body::from(whole)
    } else {
        // Each part is slow work. Between the parts, while the client reads, nothing is held.
        Body::from_stream(stream::unfold(Box::pin(body), |mut body| off_workers(async move { body.next().await.map(|part| (part, body)) })))
    };
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// A decoded segment as the API shows it.
#[derive(serde::Serialize)]
struct SegmentView<'a> {
    label: &'a str,
    meaning: &'a str,
    name: &'a str,
    raw: &'a str,
    summary: &'a str,
    tag: &'a str,
}

/// Writes the document into the three gaps of the answer: decoded_segments, formatted_text and
/// raw_payload_text, in that order because the keys of a JSON object are sorted.
fn fill_dossier(answer: String, gap: String, document: Document<'static>) -> impl Stream<Item = Result<Vec<u8>, Infallible>> + Send {
    async_stream::stream! {
        let gap = format!("\"{gap}\"");
        let mut around = answer.split(&gap);
        let mut out = Vec::with_capacity(ANSWER_CHUNK);

        out.extend(around.next().unwrap_or_default().bytes());
        out.push(b'[');
        for (i, s) in document.segments().enumerate() {
            if i > 0 { out.push(b','); }
            let view = SegmentView { label: &s.label, meaning: &s.summary, name: &s.label, raw: &s.raw, summary: &s.summary, tag: &s.tag };
            serde_json::to_writer(&mut out, &view).expect("text to memory");
            if out.len() >= ANSWER_CHUNK { yield Ok(std::mem::take(&mut out)); }
        }
        out.push(b']');

        for text in [document.formatted_text(), document.raw_text()] {
            out.extend(around.next().unwrap_or_default().bytes());
            out.push(b'"');
            for piece in text {
                // Written with quotes of its own, which do not belong in the middle of the text.
                let start = out.len();
                serde_json::to_writer(&mut out, &piece).expect("text to memory");
                out.pop();
                out.remove(start);
                if out.len() >= ANSWER_CHUNK { yield Ok(std::mem::take(&mut out)); }
            }
            out.push(b'"');
        }
        out.extend(around.next().unwrap_or_default().bytes());
        yield Ok(out);
    }
}

/// Reads a message's files, with a turn to work on them if it is large. Waits for storage without a turn, so that
/// a storage that does not answer holds up nobody else.
pub async fn read_document<const N: usize>(
    vault: &WormVault,
    dir: Option<&str>,
    size: i64,
    names: [&str; N],
) -> (anyhow::Result<[Option<Vec<u8>>; N]>, Option<SemaphorePermit<'static>>) {
    let turn = large_document(size as usize).await;
    let Some(dir) = dir else { return (Ok([const { None }; N]), turn) };
    match vault.read_files_here(dir, names).transpose() {
        Some(files) => (files, turn),
        None => {
            drop(turn);
            let files = vault.read_files(dir, names).await;
            (files, large_document(size as usize).await)
        }
    }
}

#[derive(Deserialize)]
struct SendMessageReq {
    connection_id: String,
    filename: Option<String>,
    content_type: Option<String>,
    /// UTF-8 document text (use `payload_base64` for ISO-8859-1 / UNOC EDIFACT or binary files).
    payload: Option<String>,
    /// Optional Base64-encoded raw bytes (preserves exact ISO-8859-1 / binary bytes without UTF-8 transcoding).
    payload_base64: Option<String>,
}

async fn api_send_message(State(st): State<AppState>, Json(req): Json<SendMessageReq>) -> Response {
    let conn = match st.db.get_connection(&req.connection_id) {
        Ok(Some(c)) => c,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "connection not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !conn.enabled {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "connection '{}' is disabled — enable it before sending live traffic",
                conn.name
            ),
        );
    }
    let filename = req.filename.unwrap_or_else(|| "document.edi".into());
    let ct = req.content_type.unwrap_or_else(|| "application/EDIFACT".into());
    let bytes: Vec<u8> = if let Some(ref b64) = req.payload_base64 {
        let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        match base64::engine::general_purpose::STANDARD.decode(&clean) {
            Ok(b) => b,
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, format!("invalid payload_base64: {}", e)),
        }
    } else if let Some(text) = req.payload {
        text.into_bytes()
    } else {
        return err_resp(StatusCode::BAD_REQUEST, "either 'payload' or 'payload_base64' must be provided");
    };

    // Always run outbound wire transfer in a detached task so ERP HTTP client disconnects never cancel sends!
    let res = if let Some(ref worker) = st.worker {
        worker.send_detached(conn, filename, ct, bytes).await
    } else {
        let as2 = st.as2.clone();
        let sftp = st.sftp.clone();
        let oftp2 = st.oftp2.clone();
        match tokio::spawn(off_workers(async move {
            match conn.protocol {
                Protocol::As2 => as2.send_message(&conn, &filename, &ct, &bytes).await,
                Protocol::Sftp => sftp.send_message(&conn, &filename, &ct, &bytes).await,
                Protocol::Oftp2 => oftp2.send_message(&conn, &filename, &ct, &bytes).await,
            }
        }))
        .await
        {
            Ok(r) => r,
            Err(e) => Err(anyhow::anyhow!("send task aborted: {}", e)),
        }
    };

    match res {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

async fn api_download_payload(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let rec = match st.db.get_message(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "message not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let Some(ref vdir) = rec.vault_dir else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "no document vault capsule for message"}))).into_response();
    };
    let bytes = match st.vault.read_file(vdir, "payload.bin").await {
        Ok(Some(b)) => b,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "payload.bin missing in vault"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let safe_fname: String = rec
        .filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let fname = if safe_fname.is_empty() { "payload.bin" } else { safe_fname.as_str() };
    let mut resp = (StatusCode::OK, bytes).into_response();
    let ct = HeaderValue::from_str(&rec.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", fname)) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    resp
}

#[derive(Deserialize)]
struct DeliveriesQuery {
    limit: Option<i64>,
}

async fn api_list_deliveries(State(st): State<AppState>, Query(q): Query<DeliveriesQuery>) -> Response {
    match st.db.list_deliveries(q.limit.unwrap_or(100)) {
        Ok(list) => Json(list).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct JobsQuery {
    status: Option<String>,
    limit: Option<i64>,
}

async fn api_list_jobs(State(st): State<AppState>, Query(q): Query<JobsQuery>) -> Response {
    match st.db.list_jobs(q.status.as_deref(), q.limit.unwrap_or(100)) {
        Ok(list) => Json(list).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_retry_job(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    match st.db.requeue_job(&id) {
        Ok(true) => {
            if let Some(ref w) = st.worker {
                w.wake();
            }
            st.logs.info("SYSTEM", "nordgrid::jobs", None, format!("Manually requeued job {}", id));
            Json(serde_json::json!({ "requeued": true, "id": id })).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "job not found or already succeeded/running"}))).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_get_delivery_settings(State(st): State<AppState>) -> Response {
    match st.db.get_delivery_settings() {
        Ok(s) => Json(serde_json::json!({
            "settings": s.redacted(),
            "has_default_webhook_secret": s.default_webhook_secret.as_deref().map_or(false, |v| !v.is_empty()),
            "has_alert_webhook_secret": s.alert_webhook_secret.as_deref().map_or(false, |v| !v.is_empty()),
        }))
        .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_put_delivery_settings(
    State(st): State<AppState>,
    Json(mut req): Json<DeliverySettings>,
) -> Response {
    if let Some(ref u) = req.default_webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(e) = validate_production_webhook_url(u, req.allow_private_webhooks) {
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
    }
    if let Some(ref u) = req.alert_webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Err(e) = validate_production_webhook_url(u, req.allow_private_webhooks) {
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
    }
    // Preserve stored secrets if omitted in redacted UI payload
    let existing = match st.db.get_delivery_settings() {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if req.default_webhook_secret.is_none() {
        req.default_webhook_secret = existing.default_webhook_secret;
    }
    if req.alert_webhook_secret.is_none() {
        req.alert_webhook_secret = existing.alert_webhook_secret;
    }
    if let Err(e) = st.db.set_delivery_settings(&req) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    st.logs.info("SYSTEM", "nordgrid::settings", None, "Updated gateway Corner-4 delivery & alert settings");
    api_get_delivery_settings(State(st)).await
}

async fn api_replay_message(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let orig = match st.db.get_message(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "message not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if orig.direction == Direction::Inbound {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "cannot replay an INBOUND message back to the trading partner — use POST /api/messages/{id}/redeliver to re-trigger ERP Corner-4 delivery instead",
        );
    }
    let Some(ref vdir) = orig.vault_dir else {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "no document vault capsule available for replay"}))).into_response();
    };
    let payload = match st.vault.read_verified_payload(vdir, &orig.payload_sha256).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": format!("vault evidence integrity failure: {:#}", e)})),
            )
                .into_response();
        }
    };
    let conn = match orig.connection_id.as_deref().and_then(|cid| st.db.get_connection(cid).ok().flatten()) {
        Some(c) => c,
        None => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "original connection no longer exists"}))).into_response(),
    };
    if !conn.enabled {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "connection '{}' is disabled — enable it before replaying outbound traffic",
                conn.name
            ),
        );
    }

    st.logs.info(
        conn.protocol.as_str(),
        "nordgrid::replay",
        Some(&orig.message_id),
        format!("Time-travel replaying message {} from document vault via '{}'", orig.id, conn.name),
    );

    let res = if let Some(ref worker) = st.worker {
        worker
            .send_detached(conn, orig.filename.clone(), orig.content_type.clone(), payload)
            .await
    } else {
        let as2 = st.as2.clone();
        let sftp = st.sftp.clone();
        let oftp2 = st.oftp2.clone();
        let fname = orig.filename.clone();
        let ct = orig.content_type.clone();
        match tokio::spawn(off_workers(async move {
            match conn.protocol {
                Protocol::As2 => as2.send_message(&conn, &fname, &ct, &payload).await,
                Protocol::Sftp => sftp.send_message(&conn, &fname, &ct, &payload).await,
                Protocol::Oftp2 => oftp2.send_message(&conn, &fname, &ct, &payload).await,
            }
        }))
        .await
        {
            Ok(r) => r,
            Err(e) => Err(anyhow::anyhow!("replay task aborted: {}", e)),
        }
    };
    match res {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

/// Re-triggers Corner-4 ERP delivery (durable webhook job + optional SFTP `/outbound` staging)
/// for an already-received INBOUND message using its exact raw bytes from the document vault.
async fn api_redeliver_message(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let orig = match st.db.get_message(&id) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "message not found"})),
            )
                .into_response()
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if orig.direction != Direction::Inbound {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "redeliver applies only to INBOUND messages — use POST /api/messages/{id}/replay for OUTBOUND messages",
        );
    }
    let Some(ref vdir) = orig.vault_dir else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "no document vault capsule available for redelivery",
        );
    };
    match st.vault.read_file(vdir, "payload.bin").await {
        Ok(Some(_)) => {}
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "payload.bin missing in vault"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
    st.logs.info(
        "DELIVERY",
        "nordgrid::corner4",
        Some(&orig.message_id),
        format!("Manually redelivering inbound message {} from document vault to Corner-4", orig.id),
    );
    let report = if let Some(ref worker) = st.worker {
        worker.redeliver_inbound(orig.clone())
    } else {
        let mut rep = Corner4CommitReport::default();
        match st.db.enqueue_corner4_jobs_for_message(&orig) {
            Ok(jobs) => {
                for j in jobs {
                    match j.kind.as_str() {
                        "CORNER4_SFTP_STAGE" => rep.sftp_job_id = Some(j.id),
                        "CORNER4_WEBHOOK" => rep.webhook_job_id = Some(j.id),
                        _ => {}
                    }
                }
            }
            Err(e) => rep.error = Some(e.to_string()),
        }
        rep
    };
    let ok = report.error.is_none();
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::BAD_GATEWAY
    };
    (
        status,
        Json(serde_json::json!({
            "redelivered": ok,
            "message_uuid": orig.id,
            "message_id": orig.message_id,
            "report": report,
        })),
    )
        .into_response()
}

async fn api_download_evidence(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let rec = match st.db.get_message(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "message not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let Some(ref vdir) = rec.vault_dir else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "no vault capsule"}))).into_response();
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    // Evidence with a part missing would be worse than none, so this fails if anything cannot be read.
    let (files, _turn) = read_document(&st.vault, Some(vdir), rec.payload_size, ["manifest.json", "payload.bin", "raw_wire.bin", "signed_receipt.bin"]).await;
    let [manifest, payload, wire, receipt] = match files {
        Ok(files) => files,
        Err(e) => return err_resp(StatusCode::BAD_GATEWAY, e),
    };
    let manifest = manifest.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
    let [payload_b64, wire_b64, receipt_b64] = [payload, wire, receipt].map(|f| f.map(|b| b64.encode(b)));
    let events = st.db.list_events(&rec.id).unwrap_or_default();

    let bundle = serde_json::json!({
        "format": "NORDGRID-TRANSFER-RECORD-V1",
        "exported_at": Utc::now(),
        "manifest": manifest,
        "message": rec,
        "events": events,
        "artifacts_base64": {
            "raw_wire_bin": wire_b64,
            "payload_bin": payload_b64,
            "signed_receipt_bin": receipt_b64,
        }
    });
    let mut resp = Json(bundle).into_response();
    let cd = format!("attachment; filename=\"nordgrid-evidence-{}.json\"", rec.id);
    if let Ok(v) = axum::http::HeaderValue::from_str(&cd) {
        resp.headers_mut().insert("content-disposition", v);
    }
    resp
}

// ---- CONNECTIONS ----
async fn api_list_connections(State(st): State<AppState>) -> Response {
    match st.db.list_connections() {
        Ok(list) => {
            let safe: Vec<PartnerConnection> = list.into_iter().map(PartnerConnection::redacted).collect();
            Json(safe).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Saved connections without `sftp_require_pubkey` allow passwords, so the stored type must default to false.
/// In a request, leaving it out means a key is required for a new partner, and no change for an existing one.
fn connection_from(mut body: serde_json::Value, existing: Option<&PartnerConnection>) -> serde_json::Result<PartnerConnection> {
    if let Some(fields) = body.as_object_mut() {
        fields.entry("sftp_require_pubkey").or_insert(existing.is_none_or(|c| c.sftp_require_pubkey).into());
    }
    serde_json::from_value(body)
}

async fn api_create_connection(State(st): State<AppState>, Json(body): Json<serde_json::Value>) -> Response {
    let mut conn = match connection_from(body, None) {
        Ok(conn) => conn,
        Err(e) => return err_resp(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    match validate_allowlist(&conn.sftp_allowed_ips) {
        Ok(norm) => conn.sftp_allowed_ips = norm,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    }
    match validate_allowlist(&conn.as2_allowed_ips) {
        Ok(norm) => conn.as2_allowed_ips = norm,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    }
    if let Some(ref u) = conn.webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let allow_priv = st.db.get_delivery_settings().map(|s| s.allow_private_webhooks).unwrap_or(false);
        if let Err(e) = validate_production_webhook_url(u, allow_priv) {
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
    }
    if conn.id.trim().is_empty() {
        conn.id = Uuid::now_v7().to_string();
    }
    let now = Utc::now();
    conn.created_at = now;
    conn.updated_at = now;
    match st.db.upsert_connection(&conn) {
        Ok(()) => {
            st.logs.info(conn.protocol.as_str(), "nordgrid::connections", None, format!("Created connection '{}' ({})", conn.name, conn.protocol.as_str()));
            (StatusCode::CREATED, Json(conn.redacted())).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_update_connection(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let existing = match st.db.get_connection(&id) {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let mut conn = match connection_from(body, existing.as_ref()) {
        Ok(conn) => conn,
        Err(e) => return err_resp(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    match validate_allowlist(&conn.sftp_allowed_ips) {
        Ok(norm) => conn.sftp_allowed_ips = norm,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    }
    match validate_allowlist(&conn.as2_allowed_ips) {
        Ok(norm) => conn.as2_allowed_ips = norm,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    }
    if let Some(ref u) = conn.webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let allow_priv = st.db.get_delivery_settings().map(|s| s.allow_private_webhooks).unwrap_or(false);
        if let Err(e) = validate_production_webhook_url(u, allow_priv) {
            return err_resp(StatusCode::BAD_REQUEST, e);
        }
    }
    // Preserve existing stored passwords/secrets if omitted in redacted UI update payload
    if let Some(existing) = existing {
        if conn.http_auth_pass.is_none() {
            conn.http_auth_pass = existing.http_auth_pass;
        }
        if conn.inbound_http_auth_pass.is_none() {
            conn.inbound_http_auth_pass = existing.inbound_http_auth_pass;
        }
        if conn.sftp_password.is_none() {
            conn.sftp_password = existing.sftp_password;
        }
        if conn.oftp2_password.is_none() {
            conn.oftp2_password = existing.oftp2_password;
        }
        if conn.webhook_secret.is_none() {
            conn.webhook_secret = existing.webhook_secret;
        }
    }
    conn.id = id;
    conn.updated_at = Utc::now();
    match st.db.upsert_connection(&conn) {
        Ok(()) => {
            st.logs.info(conn.protocol.as_str(), "nordgrid::connections", None, format!("Atomically updated connection '{}'", conn.name));
            Json(conn.redacted()).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct SftpAllowlistReq {
    global_allowed_ips: Vec<String>,
}

/// The gateway-wide allowlist and the SFTP partners.
fn sftp_rules(db: &Database) -> anyhow::Result<(Vec<String>, Vec<PartnerConnection>)> {
    let partners = db.list_connections()?.into_iter().filter(|c| c.protocol == Protocol::Sftp).collect();
    Ok((db.get_sftp_global_allowed_ips()?, partners))
}

async fn api_get_sftp_allowlist(State(st): State<AppState>) -> Response {
    let (global, sftp_conns) = match sftp_rules(&st.db) {
        Ok(rules) => rules,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let partner_rules: Vec<serde_json::Value> = sftp_conns
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "name": c.name,
                "username": c.sftp_username,
                "enabled": c.enabled,
                "allowed_ips": c.sftp_allowed_ips,
                "require_pubkey": c.sftp_require_pubkey,
            })
        })
        .collect();
    let firewall_export = build_firewall_export(&global, &sftp_conns);
    let shield = st.sftp.shield.snapshot();
    Json(serde_json::json!({
        "global_allowed_ips": global,
        "partner_rules": partner_rules,
        "shield": shield,
        "firewall_export": firewall_export,
        "enforcement_mode": "PRE_HANDSHAKE_TCP_GATE_AND_FAIL2BAN",
        "explanation": "Defense-in-depth SFTP hardening: (1) Edge/OS Firewall (export scripts below) drops scans & DDoS at the kernel before TCP SYN-ACK; (2) NORDGRID Pre-Handshake TCP Gate drops banned & non-whitelisted global IPs before SSH key exchange; (3) Built-in Fail2Ban auto-bans brute-force IPs (5 failures -> 15m..120m ban); (4) Per-Partner IP Allowlist + SSH Public Key Only isolates partners from each other. DNS only maps hostnames to IPs and cannot block traffic."
    }))
    .into_response()
}

async fn api_unban_sftp_ip(State(st): State<AppState>, Path(ip): Path<String>) -> Response {
    let removed = st.sftp.shield.unban_ip(&ip);
    if removed {
        st.logs.info("SFTP", "nordgrid::security", None, format!("Manually unbanned SFTP IP {}", ip));
    }
    Json(serde_json::json!({ "unbanned": removed, "ip": ip, "shield": st.sftp.shield.snapshot() })).into_response()
}

async fn api_firewall_export(State(st): State<AppState>) -> Response {
    let (global, sftp_conns) = match sftp_rules(&st.db) {
        Ok(rules) => rules,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    Json(build_firewall_export(&global, &sftp_conns)).into_response()
}

fn build_firewall_export(global: &[String], sftp_conns: &[PartnerConnection]) -> serde_json::Value {
    let mut union_ips: Vec<String> = Vec::new();
    for ip in global {
        if !union_ips.contains(ip) {
            union_ips.push(ip.clone());
        }
    }
    for c in sftp_conns {
        for ip in &c.sftp_allowed_ips {
            if !union_ips.contains(ip) {
                union_ips.push(ip.clone());
            }
        }
    }
    let effective: Vec<String> = if union_ips.is_empty() {
        vec!["<PARTNER_STATIC_IP>/32".into()]
    } else {
        union_ips.clone()
    };

    let ufw = {
        let mut lines = vec![
            "# Ubuntu / Debian UFW — drop all public traffic to SFTP (:2222) except whitelisted partners".to_string(),
            "sudo ufw deny 2222/tcp".to_string(),
        ];
        for ip in &effective {
            lines.push(format!("sudo ufw allow from {} to any port 2222 proto tcp comment 'NORDGRID SFTP'", ip));
        }
        lines.push("sudo ufw reload".to_string());
        lines.join("\n")
    };

    let nftables = {
        let v4: Vec<String> = effective.iter().filter(|s| !s.contains(':')).cloned().collect();
        let v6: Vec<String> = effective.iter().filter(|s| s.contains(':')).cloned().collect();
        let mut lines = vec![
            "# Linux nftables — drop non-whitelisted packets before TCP SYN-ACK".to_string(),
            "table inet nordgrid_edge {".to_string(),
            "  chain input {".to_string(),
            "    type filter hook input priority 0; policy accept;".to_string(),
        ];
        if !v4.is_empty() {
            lines.push(format!("    tcp dport 2222 ip saddr {{ {} }} accept", v4.join(", ")));
        }
        if !v6.is_empty() {
            lines.push(format!("    tcp dport 2222 ip6 saddr {{ {} }} accept", v6.join(", ")));
        }
        lines.push("    tcp dport 2222 counter drop".to_string());
        lines.push("  }".to_string());
        lines.push("}".to_string());
        lines.join("\n")
    };

    let windows_powershell = {
        let addrs = effective.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(", ");
        format!(
            "# Windows Server Firewall (Run PowerShell as Administrator)\nRemove-NetFirewallRule -DisplayName \"NORDGRID SFTP Allow\" -ErrorAction SilentlyContinue\nNew-NetFirewallRule -DisplayName \"NORDGRID SFTP Allow\" -Direction Inbound -Protocol TCP -LocalPort 2222 -RemoteAddress @({}) -Action Allow\nNew-NetFirewallRule -DisplayName \"NORDGRID SFTP Block Others\" -Direction Inbound -Protocol TCP -LocalPort 2222 -Action Block",
            addrs
        )
    };

    let macos_pf = {
        let list = effective.join(", ");
        format!(
            "# macOS / BSD pf (/etc/pf.anchors/nordgrid-sftp)\ntable <nordgrid_sftp_partners> persist {{ {} }}\npass in quick proto tcp from <nordgrid_sftp_partners> to any port 2222\nblock drop in quick proto tcp from any to any port 2222",
            list
        )
    };

    let aws_terraform = {
        let v4: Vec<String> = effective.iter().filter(|s| !s.contains(':')).map(|s| format!("\"{}\"", if s.contains('/') { s.clone() } else { format!("{}/32", s) })).collect();
        let cidrs = if v4.is_empty() { "\"<PARTNER_IP>/32\"".to_string() } else { v4.join(", ") };
        format!(
            "# AWS Security Group (Terraform HCL) — drops scanners at VPC edge\nresource \"aws_security_group_rule\" \"nordgrid_sftp_partners\" {{\n  type              = \"ingress\"\n  from_port         = 2222\n  to_port           = 2222\n  protocol          = \"tcp\"\n  cidr_blocks       = [{}]\n  security_group_id = aws_security_group.nordgrid.id\n  description       = \"NORDGRID SFTP whitelisted trading partners\"\n}}",
            cidrs
        )
    };

    serde_json::json!({
        "sftp_port": 2222,
        "collected_ips": union_ips,
        "scripts": {
            "ufw": ufw,
            "nftables": nftables,
            "windows_powershell": windows_powershell,
            "macos_pf": macos_pf,
            "aws_terraform": aws_terraform,
        }
    })
}

async fn api_put_sftp_allowlist(State(st): State<AppState>, Json(req): Json<SftpAllowlistReq>) -> Response {
    let normalized = match validate_allowlist(&req.global_allowed_ips) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e),
    };
    if let Err(e) = st.db.set_sftp_global_allowed_ips(&normalized) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    st.logs.info(
        "SFTP",
        "nordgrid::security",
        None,
        format!("Updated gateway-wide SFTP IP allowlist ({} rule(s)): {:?}", normalized.len(), normalized),
    );
    api_get_sftp_allowlist(State(st)).await
}

async fn api_delete_connection(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    match st.db.delete_connection(&id) {
        Ok(true) => {
            st.logs.warn("SYSTEM", "nordgrid::connections", None, format!("Deleted connection {}", id));
            Json(serde_json::json!({"deleted": true})).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "connection not found"}))).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_exchange_sheet(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let conn = match st.db.get_connection(&id) {
        Ok(Some(c)) => c,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "connection not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let local_cert_pem = conn
        .local_cert_alias
        .as_deref()
        .and_then(|a| st.db.get_certificate_by_alias(a).ok().flatten())
        .map(|c| c.pem_cert);
    let ssh_host_pub = st
        .db
        .get_certificate_by_alias("nordgrid-sftp-host")
        .ok()
        .flatten()
        .map(|c| c.pem_cert);

    let public_base = st
        .db
        .get_delivery_settings()
        .ok()
        .and_then(|s| s.public_base_url)
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .or_else(|| {
            st.public_base_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(String::from)
        });
    let as2_endpoint_display = match public_base {
        Some(base) => format!("{}/as2", base.trim_end_matches('/')),
        None => "https://<your-domain>/as2 (configure --public-url or NORDGRID_PUBLIC_URL)".to_string(),
    };

    let sheet = match conn.protocol {
        Protocol::As2 => serde_json::json!({
            "protocol": "AS2 (RFC 4130 / RFC 5402)",
            "connection_name": conn.name,
            "our_as2_id": conn.local_id,
            "your_as2_id": conn.remote_id,
            "our_as2_endpoint_url": as2_endpoint_display,
            "encryption": conn.encrypt_alg,
            "signing_micalg": conn.sign_alg,
            "compression": if conn.compress { "ZLIB (compress-before-sign)" } else { "None" },
            "mdn_mode": format!("{} ({})", conn.mdn_mode, if conn.mdn_signed { "Signed" } else { "Unsigned" }),
            "our_public_certificate_pem": local_cert_pem,
        }),
        Protocol::Sftp => serde_json::json!({
            "protocol": "SFTP (SSH File Transfer)",
            "connection_name": conn.name,
            "sftp_host": conn.sftp_host.unwrap_or_else(|| "127.0.0.1".into()),
            "sftp_port": conn.sftp_port.unwrap_or(2222),
            "username": conn.sftp_username,
            "upload_directory": conn.sftp_inbound_dir,
            "download_directory": conn.sftp_outbound_dir,
            "allowed_source_ips": if conn.sftp_allowed_ips.is_empty() { vec!["Any (not restricted on partner — set in Dashboard)".to_string()] } else { conn.sftp_allowed_ips.clone() },
            "atomic_upload_rule": "Upload as <file>.tmp then RENAME to <file>",
            "server_host_public_key": ssh_host_pub,
        }),
        Protocol::Oftp2 => serde_json::json!({
            "protocol": "OFTP2 (RFC 5024 Odette)",
            "connection_name": conn.name,
            "oftp2_host": conn.oftp2_host.unwrap_or_else(|| "127.0.0.1".into()),
            "oftp2_port": conn.oftp2_port.unwrap_or(6619),
            "our_ssid": conn.oftp2_local_ssid,
            "your_ssid": conn.oftp2_remote_ssid,
            "signed_eerp": conn.oftp2_sign_eerp,
            "our_public_certificate_pem": local_cert_pem,
        }),
    };
    Json(sheet).into_response()
}

async fn api_test_connection(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let conn = match st.db.get_connection(&id) {
        Ok(Some(c)) => c,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "connection not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !conn.enabled {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "connection '{}' is disabled — enable it before testing live wire delivery",
                conn.name
            ),
        );
    }
    let doc_num = format!("PO-{}", &Uuid::new_v4().to_string()[..6].to_uppercase());
    let (fname, ct, payload) = match conn.protocol {
        Protocol::As2 => (
            format!("{}_ORDERS.edi", doc_num),
            "application/EDIFACT",
            sample_edifact_orders(&doc_num),
        ),
        Protocol::Sftp => (
            format!("{}_PEPPOL_INVOICE.xml", doc_num),
            "application/xml",
            sample_peppol_invoice(&doc_num),
        ),
        Protocol::Oftp2 => (
            format!("{}_DESADV.edi", doc_num),
            "application/EDIFACT",
            sample_edifact_desadv(&doc_num),
        ),
    };

    let res = match conn.protocol {
        Protocol::As2 => st.as2.send_message(&conn, &fname, ct, payload.as_bytes()).await,
        Protocol::Sftp => st.sftp.send_message(&conn, &fname, ct, payload.as_bytes()).await,
        Protocol::Oftp2 => st.oftp2.send_message(&conn, &fname, ct, payload.as_bytes()).await,
    };
    match res {
        Ok(rec) => Json(rec).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

// ---- CERTIFICATES ----
async fn api_list_certs(State(st): State<AppState>) -> Response {
    match st.db.list_certificates() {
        Ok(list) => {
            let safe: Vec<CertificateRecord> = list.into_iter().map(|c| c.redacted()).collect();
            Json(safe).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct GenerateCertReq {
    alias: String,
    algorithm: String, // rsa | ecdsa | ssh_ed25519
    common_name: Option<String>,
    organization: Option<String>,
    validity_days: Option<i64>,
    kind: Option<String>,
}

async fn api_generate_cert(State(st): State<AppState>, Json(req): Json<GenerateCertReq>) -> Response {
    let cn = req.common_name.unwrap_or_else(|| format!("{}.nordgrid.local", req.alias));
    let org = req.organization.unwrap_or_else(|| "NORDGRID Sovereign Gateway".into());
    let days = req.validity_days.unwrap_or(730);

    let generated = match req.algorithm.to_lowercase().as_str() {
        "ecdsa" | "p256" => generate_x509_ecdsa(&req.alias, &cn, &org, days, req.kind.as_deref().unwrap_or("x509_local")),
        "ssh" | "ssh_ed25519" | "ed25519" => generate_ssh_ed25519(&req.alias, req.kind.as_deref().unwrap_or("ssh_partner"), &cn),
        _ => generate_x509_rsa(&req.alias, &cn, &org, days, req.kind.as_deref().unwrap_or("x509_local")),
    };

    match generated {
        Ok(rec) => {
            if let Err(e) = st.db.upsert_certificate(&rec) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            st.logs.info("CRYPTO", "nordgrid::certs", None, format!("Generated {} certificate/key '{}' (SHA256={})", rec.algorithm, rec.alias, &rec.fingerprint_sha256[..16]));
            (StatusCode::CREATED, Json(rec.redacted())).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct ImportCertReq {
    alias: String,
    kind: String, // x509_partner | x509_local | ssh_partner
    pem_cert: String,
    pem_key: Option<String>,
}

async fn api_import_cert(State(st): State<AppState>, Json(req): Json<ImportCertReq>) -> Response {
    let parsed = if req.kind == "ssh_partner" || req.pem_cert.trim().starts_with("ssh-") {
        parse_ssh_public_key(&req.alias, &req.pem_cert)
    } else {
        parse_x509_pem(&req.alias, &req.kind, &req.pem_cert, req.pem_key.as_deref())
    };
    match parsed {
        Ok(rec) => {
            if let Err(e) = st.db.upsert_certificate(&rec) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
            }
            st.logs.info("CRYPTO", "nordgrid::certs", None, format!("Imported certificate '{}' ({})", rec.alias, rec.subject));
            (StatusCode::CREATED, Json(rec.redacted())).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_delete_cert(State(st): State<AppState>, Path(alias): Path<String>) -> Response {
    match st.db.delete_certificate(&alias) {
        Ok(true) => {
            st.logs.warn("CRYPTO", "nordgrid::certs", None, format!("Deleted certificate '{}'", alias));
            Json(serde_json::json!({"deleted": true})).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "certificate not found"}))).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_download_cert(State(st): State<AppState>, Path(alias): Path<String>) -> Response {
    match st.db.get_certificate_by_alias(&alias) {
        Ok(Some(c)) => {
            let mut resp = (StatusCode::OK, c.pem_cert).into_response();
            let cd = format!("attachment; filename=\"{}.pem\"", alias.replace(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-' && ch != '_', "_"));
            if let Ok(v) = axum::http::HeaderValue::from_str(&cd) {
                resp.headers_mut().insert("content-disposition", v);
            }
            resp
        }
        Ok(None) => (StatusCode::NOT_FOUND, "Certificate not found").into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// ---- OPENAS2 MIGRATION ----
#[derive(Deserialize)]
struct OpenAs2MigrateReq {
    partnerships_xml: Option<String>,
    config_xml: Option<String>,
    import_to_db: Option<bool>,
}

async fn api_migrate_openas2(State(st): State<AppState>, Json(req): Json<OpenAs2MigrateReq>) -> Response {
    let Some(xml) = req.partnerships_xml.as_deref().filter(|xml| !xml.trim().is_empty()) else {
        return err_resp(StatusCode::BAD_REQUEST, anyhow::anyhow!("Paste the contents of partnerships.xml"));
    };
    let report = parse_openas2_xml(xml, req.config_xml.as_deref());

    match report {
        Ok(rep) => {
            if req.import_to_db.unwrap_or(false) {
                for conn in &rep.imported_connections {
                    let mut c = conn.clone();
                    if let Ok(Some(existing)) = st.db.get_connection(&c.name) {
                        c.id = existing.id;
                    }
                    if let Err(e) = st.db.upsert_connection(&c) {
                        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e);
                    }
                }
                st.logs.info(
                    "AS2",
                    "nordgrid::migrate",
                    None,
                    format!("Migrated {} OpenAS2 partnerships into NORDGRID ({} security findings)", rep.imported_connections.len(), rep.security_findings.len()),
                );
            }
            Json(rep).into_response()
        }
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

// ---- PER-CUSTOMER ISOLATED SANDBOX ENDPOINTS ----

async fn sandbox_as2_inbound(
    State(st): State<AppState>,
    Path((slug, side)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(sbx) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, format!("Unknown sandbox '{}'", slug)).into_response();
    };
    match side.to_lowercase().as_str() {
        "customer" => sbx.customer.as2.handle_inbound(headers, body).await,
        "partner" => sbx.partner.as2.handle_inbound(headers, body).await,
        _ => (StatusCode::BAD_REQUEST, "Invalid sandbox side (expected 'customer' or 'partner')").into_response(),
    }
}

async fn sandbox_as2_async_mdn(
    State(st): State<AppState>,
    Path((slug, side)): Path<(String, String)>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(sbx) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, format!("Unknown sandbox '{}'", slug)).into_response();
    };
    match side.to_lowercase().as_str() {
        "customer" => sbx.customer.as2.handle_async_mdn(headers, body).await,
        "partner" => sbx.partner.as2.handle_async_mdn(headers, body).await,
        _ => (StatusCode::BAD_REQUEST, "Invalid sandbox side (expected 'customer' or 'partner')").into_response(),
    }
}

async fn api_list_sandboxes(State(st): State<AppState>) -> impl IntoResponse {
    Json(st.sandboxes.list())
}

async fn api_create_sandbox(State(st): State<AppState>, Json(req): Json<CreateSandboxReq>) -> Response {
    match st.sandboxes.create(req).await {
        Ok(inst) => (StatusCode::CREATED, Json(inst.detail_json())).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_get_sandbox(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    match st.sandboxes.get(&slug) {
        Some(inst) => Json(inst.detail_json()).into_response(),
        None => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response(),
    }
}

async fn api_delete_sandbox(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    match st.sandboxes.delete(&slug) {
        Ok(true) => Json(serde_json::json!({"deleted": true, "slug": slug})).into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn api_update_sandbox_config(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    Json(req): Json<UpdateSandboxConfigReq>,
) -> Response {
    match st.sandboxes.update_config(&slug, req) {
        Ok(meta) => Json(meta).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_sandbox_send(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    Json(req): Json<SandboxSendReq>,
) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    match inst.send_from_customer(&req).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

async fn api_sandbox_simulate_inbound(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    Json(req): Json<SandboxSendReq>,
) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    match inst.simulate_partner_inbound(&req).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

async fn api_sandbox_test_replay(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    match inst.test_duplicate_replay().await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

async fn api_sandbox_run_suite(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    match inst.run_e2e_suite().await {
        Ok(res) => Json(res).into_response(),
        Err(e) => err_resp(StatusCode::BAD_GATEWAY, e),
    }
}

async fn api_sandbox_get_message(
    State(st): State<AppState>,
    Path((slug, side, id)): Path<(String, String, String)>,
) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    match side.to_lowercase().as_str() {
        "customer" => build_message_dossier_response(&inst.customer.db, &inst.customer.vault, &id).await,
        "partner" => build_message_dossier_response(&inst.partner.db, &inst.partner.vault, &id).await,
        _ => (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "side must be 'customer' or 'partner'"}))).into_response(),
    }
}

async fn api_sandbox_download_evidence(
    State(st): State<AppState>,
    Path((slug, side, id)): Path<(String, String, String)>,
) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    let (db, vault) = match side.to_lowercase().as_str() {
        "customer" => (&inst.customer.db, &inst.customer.vault),
        "partner" => (&inst.partner.db, &inst.partner.vault),
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "invalid side"}))).into_response(),
    };
    let rec = match db.get_message(&id) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "message not found"}))).into_response(),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let (raw_b64, pay_b64, rcpt_b64, manifest) = if let Some(ref vdir) = rec.vault_dir {
        let raw = vault.read_file(vdir, "raw_wire.bin").await.ok().flatten().map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        let pay = vault.read_file(vdir, "payload.bin").await.ok().flatten().map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        let rcpt = vault.read_file(vdir, "signed_receipt.bin").await.ok().flatten().map(|b| base64::engine::general_purpose::STANDARD.encode(b));
        let man = vault.read_file(vdir, "manifest.json").await.ok().flatten().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        (raw, pay, rcpt, man)
    } else {
        (None, None, None, None)
    };
    let bundle = serde_json::json!({
        "sandbox": slug,
        "side": side,
        "environment": "TEST_ONLY",
        "exported_at": Utc::now().to_rfc3339(),
        "record": rec,
        "evidence_manifest": manifest,
        "artifacts_base64": {
            "raw_wire_bin": raw_b64,
            "payload_bin": pay_b64,
            "signed_receipt_bin": rcpt_b64,
        }
    });
    let mut resp = Json(bundle).into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"sandbox-{}-{}-{}.evidence.json\"", slug, side, rec.id)) {
        resp.headers_mut().insert("content-disposition", v);
    }
    resp
}

async fn api_sandbox_exchange_sheet(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    match st.sandboxes.get(&slug) {
        Some(inst) => Json(inst.exchange_sheet_json()).into_response(),
        None => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response(),
    }
}

async fn api_sandbox_logs(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    let mut combined: Vec<serde_json::Value> = Vec::new();
    for entry in inst.customer.logs.recent(None, None, None, 150) {
        combined.push(serde_json::json!({ "side": "CUSTOMER", "entry": entry }));
    }
    for entry in inst.partner.logs.recent(None, None, None, 150) {
        combined.push(serde_json::json!({ "side": "PARTNER", "entry": entry }));
    }
    combined.sort_by(|a, b| {
        let ta = a["entry"]["timestamp"].as_str().unwrap_or("");
        let tb = b["entry"]["timestamp"].as_str().unwrap_or("");
        tb.cmp(ta)
    });
    combined.truncate(200);
    Json(combined).into_response()
}

async fn api_sandbox_reset(State(st): State<AppState>, Path(slug): Path<String>) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    match inst.reset() {
        Ok(()) => Json(serde_json::json!({"reset": true, "slug": slug})).into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize, Default)]
struct PromoteReq {
    protocol: Option<String>,
}

async fn api_sandbox_promote(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    body: Option<Json<PromoteReq>>,
) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    let proto = body.and_then(|j| j.0.protocol);
    match inst.promote_to_prod(&st.db, proto.as_deref()) {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => err_resp(StatusCode::BAD_REQUEST, e),
    }
}

async fn api_sandbox_webhook_sink(
    State(st): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(inst) = st.sandboxes.get(&slug) else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "sandbox not found"}))).into_response();
    };
    let sig = headers
        .get("x-nordgrid-signature-256")
        .and_then(|v| v.to_str().ok());
    let mut hdr_map = std::collections::BTreeMap::new();
    for (k, v) in headers.iter() {
        hdr_map.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
    }
    let res = inst.handle_builtin_webhook_sink(sig, hdr_map, &body);
    let status = if res["accepted"].as_bool().unwrap_or(false) {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    };
    (status, Json(res)).into_response()
}

// ---- LOGS & REAL-TIME SSE ----
#[derive(Deserialize)]
struct LogQuery {
    level: Option<String>,
    protocol: Option<String>,
    query: Option<String>,
    limit: Option<usize>,
}

async fn api_list_logs(State(st): State<AppState>, Query(q): Query<LogQuery>) -> impl IntoResponse {
    let entries = st.logs.recent(
        q.level.as_deref(),
        q.protocol.as_deref(),
        q.query.as_deref(),
        q.limit.unwrap_or(200).clamp(1, 2000),
    );
    Json(entries)
}

async fn api_logs_sse(State(st): State<AppState>) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = st.logs.subscribe();
    let mut shut = st.shutdown_rx.clone();
    let stream = async_stream::stream! {
        loop {
            tokio::select! {
                _ = shut.changed() => {
                    if *shut.borrow() {
                        break;
                    }
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(entry) => {
                            if let Ok(json) = serde_json::to_string(&entry) {
                                yield Ok(Event::default().event("log").data(json));
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    };
    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn err_resp(code: StatusCode, err: impl std::fmt::Display) -> Response {
    (code, Json(serde_json::json!({ "error": format!("{:#}", err) }))).into_response()
}

pub fn sample_edifact_orders(doc_num: &str) -> String {
    format!(
        "UNA:+.? '\nUNB+UNOC:3+7300010000001:14+7381000000012:14+261218:0945+000042'\nUNH+1+ORDERS:D:96A:UN:EAN008'\nBGM+220+{}+9'\nDTM+137:20261218:102'\nDTM+2:20261222:102'\nNAD+BY+7300010000001::9++FJORDMART AB'\nNAD+SU+7381000000012::9++NORDGRID SUPPLIER AB'\nCUX+2:SEK:9'\nLIN+1++7310865001818:EN'\nQTY+21:120:PCE'\nPRI+AAA:49.50'\nLIN+2++7310865002990:EN'\nQTY+21:60:PCE'\nPRI+AAA:125.00'\nMOA+79:13440.00'\nUNT+15+1'\nUNZ+1+000042'\n",
        doc_num
    )
}

pub fn sample_edifact_desadv(doc_num: &str) -> String {
    format!(
        "UNA:+.? '\nUNB+UNOC:3+O0013NORDGRID001:ZZ+O0013GRANVIKAB1:ZZ+261218:0950+000881'\nUNH+1+DESADV:D:07A:UN:GMI011'\nBGM+351+ASN-{}+9'\nDTM+137:20261218:102'\nNAD+SU+O0013NORDGRID001::92++NORDGRID INDUSTRIAL AB'\nNAD+DP+O0013GRANVIKAB1::92++GRANVIK MOTORS PLANT'\nLIN+1++PART-884102-A:IN'\nQTY+12:240:PCE'\nMOA+86:192000.00'\nUNT+9+1'\nUNZ+1+000881'\n",
        doc_num
    )
}

pub fn sample_peppol_invoice(doc_num: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0</cbc:CustomizationID>
  <cbc:ProfileID>urn:fdc:peppol.eu:2017:poacc:billing:01:1.0</cbc:ProfileID>
  <cbc:ID>INV-{}</cbc:ID>
  <cbc:IssueDate>2026-12-18</cbc:IssueDate>
  <cbc:DueDate>2027-01-17</cbc:DueDate>
  <cbc:DocumentCurrencyCode>SEK</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty>
    <cac:Party><cbc:EndpointID schemeID="0007">5560123456</cbc:EndpointID></cac:Party>
  </cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty>
    <cac:Party><cbc:EndpointID schemeID="0192">999888777</cbc:EndpointID></cac:Party>
  </cac:AccountingCustomerParty>
  <cac:LegalMonetaryTotal>
    <cbc:PayableAmount currencyID="SEK">28750.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
  <cac:InvoiceLine>
    <cbc:ID>1</cbc:ID>
    <cbc:InvoicedQuantity unitCode="EA">10</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="SEK">23000.00</cbc:LineExtensionAmount>
  </cac:InvoiceLine>
</Invoice>"#,
        doc_num
    )
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn management_auth_bearer_and_session_lifecycle() {
        let disabled = ManagementAuth::disabled();
        assert!(!disabled.is_enabled());
        assert!(disabled.authorize_headers(&HeaderMap::new()));

        let auth = ManagementAuth::from_optional_token(Some("super-secret-nordgrid-token-2026".into()));
        assert!(auth.is_enabled());
        assert!(!auth.authorize_headers(&HeaderMap::new()));

        // Wrong Bearer rejected
        let mut wrong = HeaderMap::new();
        wrong.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer wrong-token"));
        assert!(!auth.authorize_headers(&wrong));

        // Valid Bearer (case-insensitive scheme) accepted
        let mut good = HeaderMap::new();
        good.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer super-secret-nordgrid-token-2026"),
        );
        assert!(auth.authorize_headers(&good));

        // Issued session cookie accepted, then rejected after revoke
        let sid = auth.issue_session();
        assert_eq!(sid.len(), 64);
        let mut cookie_hdr = HeaderMap::new();
        cookie_hdr.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("other=1; {}={}", SESSION_COOKIE_NAME, sid)).unwrap(),
        );
        assert!(auth.authorize_headers(&cookie_hdr));

        auth.revoke_session(&sid);
        assert!(!auth.authorize_headers(&cookie_hdr));

        // Login rate-limiting locks out IP after LOGIN_MAX_FAILURES failed attempts
        let attacker: IpAddr = "203.0.113.55".parse().unwrap();
        assert!(auth.check_login_lockout(attacker).is_none());
        for _ in 0..(LOGIN_MAX_FAILURES - 1) {
            assert!(auth.record_login_failure(attacker).is_none());
        }
        assert!(auth.record_login_failure(attacker).is_some());
        assert!(auth.check_login_lockout(attacker).is_some());
        auth.clear_login_failures(attacker);
        assert!(auth.check_login_lockout(attacker).is_none());

        // Trusted proxy IP extraction ignores X-Forwarded-For unless trust_proxy=true AND peer is loopback/private,
        // and uses rightmost XFF hop across ALL headers to defeat client spoofing
        let mut xff_hdrs = HeaderMap::new();
        xff_hdrs.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        xff_hdrs.append("x-forwarded-for", HeaderValue::from_static("195.67.12.40"));
        let local_proxy: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let public_peer: SocketAddr = "198.51.100.9:54321".parse().unwrap();
        assert_eq!(resolve_client_ip(Some(local_proxy), &xff_hdrs, false), Some("127.0.0.1".parse().unwrap()));
        assert_eq!(resolve_client_ip(Some(local_proxy), &xff_hdrs, true), Some("195.67.12.40".parse().unwrap()));
        // Direct public peer MUST NOT spoof XFF even when trust_proxy=true
        assert_eq!(resolve_client_ip(Some(public_peer), &xff_hdrs, true), Some("198.51.100.9".parse().unwrap()));
    }
}

#[cfg(test)]
mod reload_tests {
    use super::*;
    use crate::fleet::SsoAuth;
    use nordgrid_core::fleet::SsoTicket;
    use nordgrid_core::models::MessageStatus;
    use std::io::Read;
    use tower::ServiceExt;

    const TOKEN: &str = "reload-test-token";
    const COMPRESSED: [&str; 5] =
        ["/", "/api/messages?limit=100", "/api/connections", "/api/certificates", "/api/security/sftp-allowlist"];

    fn message(n: usize) -> MessageRecord {
        let now = Utc::now();
        MessageRecord {
            id: format!("m{n}"),
            protocol: Protocol::As2,
            direction: Direction::Inbound,
            status: MessageStatus::Received,
            connection_id: None,
            partner_name: "Partner".into(),
            message_id: format!("<m{n}@partner>"),
            sender_id: "PARTNER".into(),
            receiver_id: "NORDGRID".into(),
            filename: format!("order-{n}.edi"),
            content_type: "application/edifact".into(),
            payload_size: 1,
            payload_sha256: String::new(),
            doc_format: String::new(),
            doc_type: String::new(),
            doc_number: String::new(),
            control_ref: String::new(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: true,
            encrypted: true,
            compressed: false,
            receipt_type: None,
            receipt_status: None,
            vault_dir: None,
            error_message: None,
            headers: [("disposition-notification-to".to_string(), "as2@partner".to_string())].into(),
            metadata: serde_json::json!({ "endpoint": "https://partner.example/as2" }),
            created_at: now,
            updated_at: now,
        }
    }

    /// A gateway that needs sign-in, with single sign-on and enough data for every list to be compressed.
    async fn gateway() -> (Router, AppState, PathBuf) {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-reload-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        for n in 0..5 {
            db.upsert_message(&message(n)).unwrap();
            db.upsert_connection(&PartnerConnection::new_default(format!("Partner {n}"), Protocol::Sftp)).unwrap();
            let cert = generate_x509_ecdsa(&format!("cert-{n}"), "partner.example", "Partner", 30, "x509_local").unwrap();
            db.upsert_certificate(&cert).unwrap();
        }
        let sso = SsoAuth::new("t1".into(), "k".repeat(64));
        let state = AppState {
            as2: Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap()),
            sftp: Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), dir.join("sftp")).unwrap()),
            oftp2: Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone())),
            mcp: McpHub::new(),
            sandboxes: SandboxManager::new(&dir, "127.0.0.1:8080", "127.0.0.1:10080", logs.clone(), None).unwrap(),
            worker: None,
            listeners: Vec::new(),
            data_dir: dir.clone(),
            started_at: Instant::now(),
            auth: ManagementAuth::from_optional_token(Some(TOKEN.into())).with_sso(Some(Arc::new(sso))),
            trust_proxy: false,
            public_base_url: None,
            shutdown_rx: watch::channel(false).1,
            db,
            vault,
            logs,
        };
        (build_router(state.clone()), state, dir)
    }

    fn session(st: &AppState) -> String {
        format!("{SESSION_COOKIE_NAME}={}", st.auth.issue_session())
    }

    async fn send(app: &Router, method: Method, path: &str, headers: &[(&str, &str)]) -> Response {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap()
    }

    async fn get_as(app: &Router, path: &str, cookie: &str, etag: Option<&str>) -> Response {
        let mut headers = vec![("accept-encoding", "gzip, deflate, br"), ("cookie", cookie)];
        headers.extend(etag.map(|t| ("if-none-match", t)));
        send(app, Method::GET, path, &headers).await
    }

    fn header_of(r: &Response, name: header::HeaderName) -> Option<&str> {
        r.headers().get(name).map(|v| v.to_str().unwrap())
    }

    async fn bytes(r: Response) -> Vec<u8> {
        axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()
    }

    #[tokio::test]
    async fn gzip_holds_the_same_bytes_and_plain_clients_see_no_difference() {
        let (app, st, dir) = gateway().await;
        let me = session(&st);
        for path in COMPRESSED {
            let plain = send(&app, Method::GET, path, &[("cookie", &me)]).await;
            assert_eq!(plain.status(), StatusCode::OK);
            assert!(header_of(&plain, header::CONTENT_ENCODING).is_none(), "{path}");
            assert!(header_of(&plain, header::ETAG).is_none() && header_of(&plain, header::CACHE_CONTROL).is_none(), "{path}");
            let length: usize = header_of(&plain, header::CONTENT_LENGTH).unwrap().parse().unwrap();
            let plain = bytes(plain).await;
            assert_eq!(length, plain.len());

            let zipped = get_as(&app, path, &me, None).await;
            assert_eq!(header_of(&zipped, header::CONTENT_ENCODING), Some("gzip"), "{path}");
            assert_eq!(header_of(&zipped, header::CACHE_CONTROL), Some("private, no-cache"));
            assert_eq!(header_of(&zipped, header::VARY), Some("accept-encoding, authorization, cookie"));
            let zipped = bytes(zipped).await;
            assert!(zipped.len() < plain.len());
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&zipped[..]).read_to_end(&mut out).unwrap();
            assert_eq!(out, plain, "{path}");

            let refused = send(&app, Method::GET, path, &[("cookie", &me), ("accept-encoding", "gzip;q=0")]).await;
            assert!(header_of(&refused, header::CONTENT_ENCODING).is_none());
            assert_eq!(bytes(refused).await, plain);

            let head = send(&app, Method::HEAD, path, &[("cookie", &me), ("accept-encoding", "gzip")]).await;
            assert_eq!(head.status(), StatusCode::OK);
            assert!(header_of(&head, header::ETAG).is_none());
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn an_unchanged_list_is_a_304_and_a_change_is_sent_in_full() {
        let (app, st, dir) = gateway().await;
        let me = session(&st);
        for path in COMPRESSED {
            let etag = header_of(&get_as(&app, path, &me, None).await, header::ETAG).unwrap().to_string();
            for sent in [etag.clone(), format!("\"other\", {etag}")] {
                let same = get_as(&app, path, &me, Some(&sent)).await;
                assert_eq!(same.status(), StatusCode::NOT_MODIFIED, "{path}");
                assert_eq!(header_of(&same, header::ETAG), Some(etag.as_str()));
                assert_eq!(header_of(&same, header::CACHE_CONTROL), Some("private, no-cache"));
                assert!(header_of(&same, header::CONTENT_ENCODING).is_none());
                assert!(bytes(same).await.is_empty());
            }
        }
        let path = COMPRESSED[1];
        let etag = header_of(&get_as(&app, path, &me, None).await, header::ETAG).unwrap().to_string();
        st.db.upsert_message(&message(99)).unwrap();
        let changed = get_as(&app, path, &me, Some(&etag)).await;
        assert_eq!(changed.status(), StatusCode::OK);
        assert_ne!(header_of(&changed, header::ETAG), Some(etag.as_str()));
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_known_etag_gives_nothing_to_someone_who_may_not_see_the_data() {
        let (app, st, dir) = gateway().await;
        let me = session(&st);
        let ticket = SsoTicket {
            tenant: "t1".into(),
            email: "v@example.com".into(),
            role: "viewer".into(),
            support: false,
            jti: "j1".into(),
            exp: Utc::now() + chrono::Duration::seconds(60),
            session_exp: Utc::now() + chrono::Duration::hours(1),
        }
        .sign(&"k".repeat(64))
        .unwrap();
        let (sid, _) = st.auth.sso.as_ref().unwrap().redeem(&ticket).unwrap();
        let viewer = format!("nordgrid_sso={sid}");

        let mut etags = Vec::new();
        for path in COMPRESSED {
            let etag = header_of(&get_as(&app, path, &me, None).await, header::ETAG).unwrap().to_string();
            assert_eq!(get_as(&app, path, &viewer, Some(&etag)).await.status(), StatusCode::NOT_MODIFIED);
            etags.push(etag);
        }
        st.auth.revoke_session(me.split_once('=').unwrap().1);
        assert_eq!(send(&app, Method::POST, "/api/auth/logout", &[("cookie", &viewer)]).await.status(), StatusCode::OK);

        for (path, etag) in COMPRESSED.iter().zip(&etags) {
            for who in [me.as_str(), viewer.as_str(), "nordgrid_session=guess", "none=1"] {
                for sent in [etag.as_str(), "*"] {
                    let r = get_as(&app, path, who, Some(sent)).await;
                    assert_ne!(header_of(&r, header::ETAG), Some(etag.as_str()));
                    if *path == "/" {
                        assert_eq!(r.status(), StatusCode::OK);
                        let mut page = String::new();
                        flate2::read::GzDecoder::new(&bytes(r).await[..]).read_to_string(&mut page).unwrap();
                        assert_eq!(page, LOGIN_HTML);
                    } else {
                        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
                        assert!(String::from_utf8(bytes(r).await).unwrap().contains("Authentication required"));
                    }
                }
            }
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn messages_that_may_hold_a_partner_secret_are_not_compressed() {
        let (app, st, dir) = gateway().await;
        let me = session(&st);
        let path = COMPRESSED[1];
        assert!(!may_hold_secret(&message(1)));
        let mut link = message(1);
        link.metadata = serde_json::json!({ "endpoint": "https://user:pw@partner.example/as2" });
        let mut error = message(1);
        error.error_message = Some("error sending request for url (https://partner.example/as2?token=1)".into());
        assert!(may_hold_secret(&link) && may_hold_secret(&error));

        assert_eq!(header_of(&get_as(&app, path, &me, None).await, header::CONTENT_ENCODING), Some("gzip"));
        let mut key = message(77);
        key.headers.insert("x-api-key".into(), "partner-secret".into());
        st.db.upsert_message(&key).unwrap();
        let r = get_as(&app, path, &me, None).await;
        assert!(header_of(&r, header::CONTENT_ENCODING).is_none());
        let etag = header_of(&r, header::ETAG).unwrap().to_string();
        assert_eq!(get_as(&app, path, &me, Some(&etag)).await.status(), StatusCode::NOT_MODIFIED);
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_sandbox_token_sends_into_its_own_sandbox_and_does_nothing_else() {
        let (app, st, dir) = gateway().await;
        let mut tokens = Vec::new();
        for name in ["acme", "other"] {
            let req = CreateSandboxReq { customer_name: name.into(), slug: None, webhook_url: None, auto_contrl: None };
            tokens.push(format!("Bearer {}", st.sandboxes.create(req).await.unwrap().snapshot_meta().api_token));
        }
        let call = async |method: Method, path: &str, auth: Option<&str>, cookie: Option<&str>| {
            let mut req = Request::builder().method(method).uri(path).header("content-type", "application/json");
            for (name, value) in [("authorization", auth), ("cookie", cookie)] {
                if let Some(value) = value {
                    req = req.header(name, value);
                }
            }
            let body = Body::from(r#"{"protocol":"SFTP","template":"orders"}"#);
            app.clone().oneshot(req.body(body).unwrap()).await.unwrap().status()
        };
        let send = "/api/sandboxes/acme/send";
        let admin = format!("Bearer {TOKEN}");
        assert_eq!(call(Method::POST, send, Some(&tokens[0]), None).await, StatusCode::OK);
        assert_eq!(call(Method::POST, send, Some(&admin), None).await, StatusCode::OK);
        assert_eq!(call(Method::POST, send, None, Some(&session(&st))).await, StatusCode::OK);
        for auth in [None, Some(tokens[1].as_str()), Some("Bearer ng_test_wrong"), Some("Bearer wrong")] {
            assert_eq!(call(Method::POST, send, auth, None).await, StatusCode::UNAUTHORIZED, "{auth:?}");
        }
        assert_eq!(call(Method::POST, "/api/sandboxes/none/send", Some(&tokens[0]), None).await, StatusCode::UNAUTHORIZED);
        for (method, path) in [
            (Method::GET, "/api/sandboxes/acme"),
            (Method::DELETE, "/api/sandboxes/acme"),
            (Method::POST, "/api/sandboxes/acme/reset"),
            (Method::POST, "/api/sandboxes/acme/promote"),
            (Method::GET, "/api/sandboxes"),
            (Method::GET, "/api/connections"),
            (Method::POST, "/mcp"),
        ] {
            assert_eq!(call(method, path, Some(&tokens[0]), None).await, StatusCode::UNAUTHORIZED, "{path}");
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn a_partner_needs_a_key_unless_someone_chose_otherwise() {
        let (app, _st, dir) = gateway().await;
        let save = async |method: Method, path: &str, sent: Option<bool>| {
            let mut body = serde_json::json!(PartnerConnection::new_default(format!("{path} {sent:?}"), Protocol::Sftp));
            body["id"] = "".into();
            body.as_object_mut().unwrap().remove("sftp_require_pubkey");
            if let Some(sent) = sent {
                body["sftp_require_pubkey"] = sent.into();
            }
            let req = Request::builder().method(method).uri(path).header("content-type", "application/json").header("authorization", format!("Bearer {TOKEN}"));
            let answer = app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
            assert!(answer.status().is_success(), "{}", answer.status());
            let answer = axum::body::to_bytes(answer.into_body(), 1 << 20).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&answer).unwrap()["sftp_require_pubkey"] == true
        };
        let new = "/api/connections";
        assert!(save(Method::POST, new, None).await);
        assert!(!save(Method::POST, new, Some(false)).await);
        let one = "/api/connections/one";
        for (sent, saved) in [(None, true), (None, true), (Some(false), false), (None, false), (Some(true), true), (None, true)] {
            assert_eq!(save(Method::PUT, one, sent).await, saved, "{sent:?}");
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn every_other_route_is_left_alone() {
        let (app, st, dir) = gateway().await;
        let me = session(&st);
        for path in [
            "/api/logs/stream",
            "/api/logs",
            "/api/sandboxes",
            "/api/stats",
            "/api/mcp/info",
            "/mcp",
            "/api/messages/m1",
            "/api/messages/m1/payload",
            "/api/messages/m1/evidence",
            "/api/certificates/cert-1/download",
        ] {
            let r = get_as(&app, path, &me, None).await;
            assert_ne!(r.status(), StatusCode::UNAUTHORIZED);
            for name in [header::CONTENT_ENCODING, header::ETAG, header::VARY] {
                assert!(header_of(&r, name.clone()).is_none(), "{path} {name}");
            }
        }
        let wrong = send(&app, Method::DELETE, "/api/connections", &[("cookie", &me)]).await;
        assert_eq!(wrong.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(header_of(&wrong, header::ALLOW).map(|a| a.contains("GET") && a.contains("POST")), Some(true));
        std::fs::remove_dir_all(dir).ok();
    }
}

#[cfg(test)]
mod dossier_tests {
    use super::*;
    use axum::body::HttpBody;
    use serde_json::{json, Value};

    fn setup() -> (std::path::PathBuf, Database, WormVault, SftpEngine, PartnerConnection) {
        let dir = std::env::temp_dir().join(format!("nordgrid-dossier-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let sftp = SftpEngine::new(db.clone(), vault.clone(), LogHub::new(dir.join("logs")).unwrap(), dir.join("sftp")).unwrap();
        let conn = PartnerConnection::new_default("P".into(), Protocol::Sftp);
        db.upsert_connection(&conn).unwrap();
        (dir, db, vault, sftp, conn)
    }

    /// Clients that open large documents and read slowly, or not at all, hold up nobody.
    #[test]
    fn sending_a_large_document_holds_up_nobody() {
        use std::time::{Duration, Instant};
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let (dir, db, vault, sftp, conn) = setup();
        rt.block_on(async {
            let payload = format!("UNB+UNOC:3+A+B+261221:1945+1'{}", "LIN+1++7:EN'".repeat(ANSWER_IN_ONE_PIECE / 8));
            sftp.ingest_inbound_file(&conn, "a", payload.as_bytes()).unwrap();
            let id = db.list_messages(&MessageFilter::default()).unwrap()[0].id.clone();

            // More of them than there are turns. Each reads the first part and then stops.
            let clients = std::thread::available_parallelism().unwrap().get() + 1;
            let mut slow = Vec::new();
            for _ in 0..clients {
                let open = build_message_dossier_response(&db, &vault, &id);
                let resp = tokio::time::timeout(Duration::from_secs(20), open).await.expect("a client that reads slowly keeps its turn");
                let mut parts = resp.into_body().into_data_stream();
                assert!(!parts.next().await.unwrap().unwrap().is_empty());
                slow.push(parts);
            }

            // The only worker goes on with other tasks while a client reads all of it.
            let mut rest = slow.pop().unwrap();
            let begun = Instant::now();
            let reader = tokio::spawn(async move { while rest.next().await.is_some() {} });
            let (mut last, mut longest) = (Instant::now(), Duration::ZERO);
            while !reader.is_finished() {
                tokio::spawn(tokio::time::sleep(Duration::from_millis(1))).await.unwrap();
                longest = longest.max(last.elapsed());
                last = Instant::now();
            }
            assert!(longest < begun.elapsed() / 3, "others waited {longest:?} of {:?}", begun.elapsed());
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn opening_a_message_gives_the_whole_document_at_any_size() {
        let (dir, db, vault, sftp, conn) = setup();
        let documents = [
            ("UNB+UNOC:3+A+B+261221:1945+1'UNH+1+ORDERS:D:96A:UN'", "LIN+1++7\"3\\:EN'FTX+AAI+++Räksmörgås?'s €'\n", ""),
            ("<Order>", "<ID a='1'>å\t\"</ID>\n", "</Order>"),
            ("[1", ",{\"b\":1,\"a\":\"å\"}\n", "]"),
            ("text", "\u{1} a line of plain text\r\n", ""),
        ];
        let binary = b"\xe5\xe4 some latin-1 text";
        let mut last_rec = None;
        // Once below ANSWER_IN_ONE_PIECE and once just above it for every format.
        for large in [false, true] {
            let mut payloads: Vec<Vec<u8>> = documents
                .iter()
                .map(|(head, body, tail)| {
                    let repeat = if large { ANSWER_IN_ONE_PIECE / body.len() + 1 } else { 1 };
                    format!("{head}{}{tail}", body.repeat(repeat)).into_bytes()
                })
                .collect();
            payloads.push(binary.repeat(if large { ANSWER_IN_ONE_PIECE / binary.len() + 1 } else { 1 }));
            for payload in payloads {
                assert_eq!(payload.len() > ANSWER_IN_ONE_PIECE, large);
                sftp.ingest_inbound_file(&conn, "a", &payload).unwrap();
                let sha = nordgrid_core::vault::sha256_hex(&payload);
                let rec = db.list_messages(&MessageFilter::default()).unwrap().into_iter().find(|m| m.payload_sha256 == sha).unwrap();

                let resp = build_message_dossier_response(&db, &vault, &rec.id).await;
                assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
                assert_eq!(resp.body().size_hint().exact().is_none(), large, "answers above ANSWER_IN_ONE_PIECE must stream");
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                let answer: Value = serde_json::from_slice(&bytes).unwrap();
                assert!(bytes == serde_json::to_vec(&answer).unwrap(), "not written the way serde_json writes it");

                let doc = Document::open(payload.as_slice().into(), &rec.content_type);
                let segments: Vec<Value> = doc.segments().map(|s| json!({"tag": s.tag, "label": s.label, "name": s.label, "raw": s.raw, "summary": s.summary, "meaning": s.summary})).collect();
                let preview = &answer["parsed_preview"];
                assert!(answer["raw_payload_text"] == String::from_utf8_lossy(&payload).as_ref());
                assert!(preview["formatted_text"] == doc.formatted_text().collect::<String>());
                assert!(preview["decoded_segments"] == Value::Array(segments));
                assert_eq!((&preview["doc_type"], &answer["record"]["id"]), (&json!(rec.doc_type), &json!(rec.id)));
                last_rec = Some(rec);
            }
        }
        // When the payload file is missing, the answer stays a small JSON object without a document.
        let rec = last_rec.unwrap();
        std::fs::remove_file(vault.root().join(rec.vault_dir.as_deref().unwrap()).join("payload.bin")).unwrap();
        let resp = build_message_dossier_response(&db, &vault, &rec.id).await;
        assert!(resp.body().size_hint().exact().is_some());
        let answer: Value = serde_json::from_slice(&axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert!(answer["parsed_preview"].is_null() && answer["raw_payload_text"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_client_that_hangs_up_or_a_panic_gives_back_the_turn() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;
        let begun = std::sync::Arc::new(tokio::sync::Notify::new());
        let b = begun.clone();
        let app = Router::new()
            .route("/slow", get(|| async move {
                let _turns = (STATS.lock().await, SEARCH.lock().await);
                b.notify_one();
                futures::future::pending::<()>().await
            }))
            .route("/panics", get(|| async {
                let _turns = (STATS.lock().await, SEARCH.lock().await);
                if true { panic!("on purpose") }
            }))
            .layer(middleware::from_fn(run_off_workers));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let ask = |path: &'static str| async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
            c
        };

        let works = ask("/slow").await;
        begun.notified().await;
        let waits = ask("/slow").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(STATS.try_lock().is_err());
        drop((waits, works));
        let _panics = ask("/panics").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        for turn in [&STATS, &SEARCH] {
            assert!(tokio::time::timeout(Duration::from_secs(5), turn.lock()).await.is_ok(), "a turn is lost");
        }
    }

    #[tokio::test]
    async fn unreadable_secrets_and_allowlist_fail_closed() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (dir, db, vault, sftp, mut conn) = setup();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let (_, shutdown_rx) = watch::channel(false);
        let st = AppState {
            db: db.clone(),
            vault: vault.clone(),
            logs: logs.clone(),
            as2,
            sftp: Arc::new(sftp),
            oftp2,
            mcp: McpHub::new(),
            sandboxes: SandboxManager::new(&dir, "127.0.0.1:0", "127.0.0.1:0", logs, None).unwrap(),
            worker: None,
            listeners: vec![],
            data_dir: dir.clone(),
            started_at: Instant::now(),
            auth: ManagementAuth::disabled(),
            trust_proxy: false,
            public_base_url: None,
            shutdown_rx,
        };

        // 1. Corrupt SFTP allowlist fails closed on allowlist and firewall-export endpoints.
        db.set_setting("sftp_global_allowed_ips", "[\"10.0.0.0/8\"").unwrap();
        assert_eq!(api_get_sftp_allowlist(State(st.clone())).await.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(api_firewall_export(State(st.clone())).await.status(), StatusCode::INTERNAL_SERVER_ERROR);

        // 2. Unreadable encrypted connection & delivery secrets fail closed without wiping stored values.
        let cipher = nordgrid_core::secrets::SecretCipher::from_raw_key(&"k".repeat(40)).unwrap();
        let enc_db = Database::open_with_cipher(&dir.join("t.sqlite"), Some(cipher)).unwrap();
        conn.sftp_password = Some("keep-me".into());
        enc_db.upsert_connection(&conn).unwrap();
        let mut ds = DeliverySettings::default();
        ds.default_webhook_secret = Some("keep-hook".into());
        enc_db.set_delivery_settings(&ds).unwrap();

        let mut redacted = conn.clone();
        redacted.sftp_password = None;
        assert_eq!(
            api_update_connection(State(st.clone()), Path(conn.id.clone()), Json(serde_json::json!(redacted))).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(enc_db.get_connection(&conn.id).unwrap().unwrap().sftp_password.as_deref(), Some("keep-me"));

        let mut redacted_ds = DeliverySettings::default();
        redacted_ds.default_webhook_secret = None;
        assert_eq!(
            api_put_delivery_settings(State(st), Json(redacted_ds)).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(enc_db.get_delivery_settings().unwrap().default_webhook_secret.as_deref(), Some("keep-hook"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
