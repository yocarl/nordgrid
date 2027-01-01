//! Hooks used when this gateway is run by the NORDGRID control plane:
//! single sign-on tickets, read-only roles, a per-user audit trail and one telemetry endpoint.
//! Everything here is inactive on a self-hosted gateway without NORDGRID_SSO_SECRET.

use crate::api::AppState;
use crate::documents;
use axum::Json;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use chrono::{DateTime, Utc};
use nordgrid_core::fleet::{CertInfo, ConnectionInfo, GatewaySummary, SsoTicket};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const COOKIE: &str = "nordgrid_sso";

#[derive(Clone, Debug)]
pub struct SsoSession {
    pub email: String,
    pub role: String,
    pub support: bool,
    pub exp: DateTime<Utc>,
}

pub struct SsoAuth {
    tenant: String,
    secret: String,
    sessions: Mutex<HashMap<String, SsoSession>>,
    used: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl SsoAuth {
    pub fn new(tenant: String, secret: String) -> Self {
        Self { tenant, secret, sessions: Default::default(), used: Default::default() }
    }

    pub fn from_env() -> Option<Arc<Self>> {
        let get = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let (tenant, secret) = (get("NORDGRID_SSO_TENANT")?, get("NORDGRID_SSO_SECRET")?);
        if secret.len() < 32 {
            tracing::error!("NORDGRID_SSO_SECRET is shorter than 32 characters; single sign-on stays off");
            return None;
        }
        Some(Arc::new(Self::new(tenant, secret)))
    }

    /// Redeems a ticket once and returns the new session id.
    pub fn redeem(&self, token: &str) -> anyhow::Result<(String, SsoSession)> {
        let now = Utc::now();
        let t = SsoTicket::verify(token, &self.secret, &self.tenant, now)?;
        {
            let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
            used.retain(|_, exp| *exp > now);
            if used.insert(t.jti.clone(), t.exp).is_some() {
                anyhow::bail!("sign-in ticket was already used");
            }
        }
        let sid = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let s = SsoSession { email: t.email, role: t.role, support: t.support, exp: t.session_exp };
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, s| s.exp > now);
        map.insert(key(&sid), s.clone());
        Ok((sid, s))
    }

    pub fn session(&self, headers: &HeaderMap) -> Option<SsoSession> {
        let sid = crate::api::extract_cookie(headers, COOKIE)?;
        let map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key(sid)).filter(|s| s.exp > Utc::now()).cloned()
    }

    pub fn revoke(&self, headers: &HeaderMap) {
        if let Some(sid) = crate::api::extract_cookie(headers, COOKIE) {
            self.sessions.lock().unwrap_or_else(|e| e.into_inner()).remove(&key(sid));
        }
    }
}

fn key(sid: &str) -> String {
    hex::encode(Sha256::digest(sid.as_bytes()))
}

/// Read-only users may look at everything and change nothing.
pub fn role_allows(session: &SsoSession, method: &Method) -> bool {
    session.role == "admin" || matches!(*method, Method::GET | Method::HEAD)
}

pub fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "Your role is read-only on this gateway." }))).into_response()
}

pub fn audit(st: &AppState, s: &SsoSession, method: &Method, path: &str, status: StatusCode) {
    // Support staff opening a customer's document, evidence or key is recorded too, not only changes.
    // Lists and status pages hold no contents and refresh by themselves, so they would only bury the rest.
    let reads_content = s.support && (path.starts_with("/api/messages/") || path.contains("/messages/") || path.ends_with("/download"));
    if matches!(*method, Method::GET | Method::HEAD) && !reads_content {
        return;
    }
    let who = if s.support { format!("{} (NORDGRID support)", s.email) } else { s.email.clone() };
    st.logs.info("AUDIT", "nordgrid::audit", None, format!("{who} {method} {path} -> {}", status.as_u16()));
}

#[derive(Deserialize)]
pub struct SsoForm {
    ticket: String,
}

pub async fn api_sso_login(State(st): State<AppState>, Form(f): Form<SsoForm>) -> Response {
    let Some(sso) = st.auth.sso.clone() else {
        return (StatusCode::NOT_FOUND, "Single sign-on is not enabled on this gateway").into_response();
    };
    let (sid, s) = match sso.redeem(&f.ticket) {
        Ok(v) => v,
        Err(e) => {
            st.logs.warn("SECURITY", "nordgrid::auth", None, format!("Rejected single sign-on: {e}"));
            return (StatusCode::UNAUTHORIZED, Html("<!doctype html><meta charset=utf-8><title>Sign-in failed</title><p>This sign-in link is no longer valid. Go back to the control plane and open the gateway again.</p>")).into_response();
        }
    };
    st.logs.info(
        "AUDIT",
        "nordgrid::audit",
        None,
        format!("{}{} signed in as {}", s.email, if s.support { " (NORDGRID support)" } else { "" }, s.role),
    );
    let max_age = (s.exp - Utc::now()).num_seconds().max(0);
    // The page navigates itself so the Strict cookie is sent even when the control plane is on another site.
    let mut resp = Html("<!doctype html><meta charset=utf-8><title>Signing in</title><script>location.replace('/')</script><noscript><a href=\"/\">Open the gateway</a></noscript>").into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("{COOKIE}={sid}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={max_age}")) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    resp
}

pub async fn api_summary(State(st): State<AppState>) -> Response {
    let built = tokio::task::spawn_blocking(move || -> anyhow::Result<GatewaySummary> {
        let stats = nordgrid_core::fleet_db::message_stats(&st.data_dir.join("nordgrid.sqlite"))?;
        let jobs = st.db.job_counts()?;
        let count = |k: &str| jobs.get(k).copied().unwrap_or(0);
        let conns = st.db.list_connections()?;
        let webhook_configured = st.db.get_delivery_settings()?.default_webhook_url.is_some_and(|u| !u.is_empty())
            || conns.iter().any(|c| c.webhook_url.as_deref().is_some_and(|u| !u.is_empty()));
        Ok(GatewaySummary {
            version: nordgrid_core::fleet::VERSION.into(),
            uptime_secs: st.started_at.elapsed().as_secs(),
            ready: st.db.health_check().is_ok() && st.vault.health_check().is_ok(),
            encryption_at_rest: st.db.encryption_enabled(),
            connections: conns
                .iter()
                .map(|c| ConnectionInfo { name: c.name.clone(), protocol: c.protocol.as_str().into(), enabled: c.enabled })
                .collect(),
            certificates: st
                .db
                .list_certificates()?
                .into_iter()
                .map(|c| CertInfo { alias: c.alias, kind: c.kind, not_after: c.not_after })
                .collect(),
            failed_24h: stats.failed_24h,
            dead_jobs: count("DEAD"),
            pending_jobs: count("PENDING") + count("RUNNING"),
            sftp_bans: st.sftp.shield.snapshot().active_bans.len() as i64,
            last_message_at: stats.last_message_at,
            usage: stats.usage,
            webhook_configured,
            documents_moved_until: documents::moved_until(&st.db)?,
            documents_moved_bytes: st.db.get_setting(documents::MOVED_BYTES)?.and_then(|v| v.parse().ok()).unwrap_or(0),
            documents_error: st.db.get_setting(documents::ERROR)?.filter(|e| !e.is_empty()),
        })
    })
    .await;
    match built {
        Ok(Ok(s)) => Json(s).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": format!("{e:#}") }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e.to_string() }))).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn ticket_is_single_use_and_viewer_cannot_write() {
        let secret = "k".repeat(64);
        let sso = SsoAuth::new("t1".into(), secret.clone());
        let now = Utc::now();
        let tok = SsoTicket {
            tenant: "t1".into(),
            email: "v@example.com".into(),
            role: "viewer".into(),
            support: false,
            jti: "j1".into(),
            exp: now + Duration::seconds(60),
            session_exp: now + Duration::hours(1),
        }
        .sign(&secret)
        .unwrap();
        let (sid, s) = sso.redeem(&tok).unwrap();
        assert!(sso.redeem(&tok).is_err(), "ticket must be single use");
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("{COOKIE}={sid}")).unwrap());
        assert_eq!(sso.session(&h).unwrap().email, "v@example.com");
        assert!(role_allows(&s, &Method::GET));
        assert!(!role_allows(&s, &Method::POST) && !role_allows(&s, &Method::DELETE));
        sso.revoke(&h);
        assert!(sso.session(&h).is_none());
    }
}
