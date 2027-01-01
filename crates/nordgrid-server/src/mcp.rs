use crate::api::{search_turn, sample_edifact_desadv, sample_edifact_orders, sample_peppol_invoice, AppState};
use crate::guide::{build_guide_payload, explain_topic};
use crate::sandbox::{CreateSandboxReq, SandboxSendReq, UpdateSandboxConfigReq};
use chrono::{DateTime, Utc};
use nordgrid_core::edi::{generate_edifact_contrl, pretty_json, without_bom, Document};
use nordgrid_core::ip_filter::validate_allowlist;
use nordgrid_core::models::{FaultProfile, MessageFilter, PartnerConnection, Protocol, endpoint_for_logs, url_for_logs};
use nordgrid_core::openas2_migrate::{migrate_from_dir, parse_openas2_xml};
use nordgrid_crypto::certs::{
    generate_ssh_ed25519, generate_x509_ecdsa, generate_x509_rsa, parse_ssh_public_key,
    parse_x509_pem,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const CONFIRM_TOKEN_TTL_SECS: i64 = 600;

#[derive(Debug, Clone, Serialize)]
pub struct McpCallAudit {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub tool: String,
    pub mode: String, // READ | DRY_RUN | EXECUTED | BLOCKED | ERROR
    pub ok: bool,
    pub duration_ms: u64,
    pub summary: String,
}

#[derive(Debug, Clone)]
struct PendingConfirm {
    tool: String,
    args_hash: String,
    expires_at: DateTime<Utc>,
}

#[derive(Default)]
pub struct McpHub {
    tokens: Mutex<HashMap<String, PendingConfirm>>,
    recent_calls: Mutex<VecDeque<McpCallAudit>>,
}

impl McpHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn call_count(&self) -> usize {
        self.recent_calls.lock().map(|q| q.len()).unwrap_or(0)
    }

    pub fn recent_calls(&self) -> Vec<McpCallAudit> {
        self.recent_calls
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn record_call(&self, entry: McpCallAudit) {
        if let Ok(mut q) = self.recent_calls.lock() {
            q.push_front(entry);
            while q.len() > 100 {
                q.pop_back();
            }
        }
    }

    fn issue_token(&self, tool: &str, canonical_args: &Value) -> String {
        let hash = hash_canonical(tool, canonical_args);
        let token = format!("ngc_{}", Uuid::new_v4().simple());
        let expires_at = Utc::now() + chrono::Duration::seconds(CONFIRM_TOKEN_TTL_SECS);
        if let Ok(mut map) = self.tokens.lock() {
            let now = Utc::now();
            map.retain(|_, v| v.expires_at > now);
            while map.len() >= 256 {
                if let Some(oldest_k) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_k);
                } else {
                    break;
                }
            }
            map.insert(
                token.clone(),
                PendingConfirm {
                    tool: tool.to_string(),
                    args_hash: hash,
                    expires_at,
                },
            );
        }
        token
    }

    fn consume_token(&self, token: &str, tool: &str, canonical_args: &Value) -> Result<(), String> {
        let mut map = self
            .tokens
            .lock()
            .map_err(|_| "internal token store lock error".to_string())?;
        let now = Utc::now();
        map.retain(|_, v| v.expires_at > now);

        let Some(entry) = map.get(token) else {
            return Err("Invalid or expired confirm_token. Run this tool with dry_run=true first to obtain a fresh confirm_token.".into());
        };
        if entry.tool != tool {
            return Err(format!(
                "confirm_token belongs to tool '{}', not '{}'. Run a fresh dry_run for '{}'.",
                entry.tool, tool, tool
            ));
        }
        let expected_hash = hash_canonical(tool, canonical_args);
        if entry.args_hash != expected_hash {
            return Err("Parameters changed since dry_run preview! Re-run with dry_run=true to preview the new parameters and obtain a matching confirm_token.".into());
        }
        map.remove(token);
        Ok(())
    }
}

fn hash_canonical(tool: &str, args: &Value) -> String {
    let mut cleaned = args.clone();
    if let Some(obj) = cleaned.as_object_mut() {
        obj.remove("dry_run");
        obj.remove("confirm_token");
    }
    let normalized = canonical_json(&cleaned);
    let mut h = Sha256::new();
    h.update(tool.as_bytes());
    h.update(b"|");
    h.update(normalized.as_bytes());
    hex::encode(h.finalize())
}

fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), canonical_json(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        _ => serde_json::to_string(v).unwrap_or_default(),
    }
}

/// JSON-RPC 2.0 request envelope for MCP
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    #[allow(dead_code)]
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Handles a single MCP JSON-RPC 2.0 request (used by BOTH HTTP `POST /mcp` AND stdio `nordgrid mcp`).
pub async fn handle_jsonrpc(state: &AppState, req: JsonRpcRequest) -> Option<Value> {
    let id = req.id.clone();
    let method = req.method.as_str();

    // Notifications (no id) require no response per JSON-RPC 2.0
    if id.is_none() && method.starts_with("notifications/") {
        return None;
    }

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false }
            },
            "serverInfo": {
                "name": "nordgrid-mcp",
                "title": "NORDGRID Sovereign B2B/EDI Gateway MCP",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "NORDGRID is a cross-platform AS2 1.2, SFTP, and OFTP2 EDI gateway. ALWAYS start by calling `nordgrid_status` to learn real partner IDs and certificate aliases. Tools that change partners or certificates, send documents, or reset or promote a sandbox default to `dry_run: true` and return a single-use `confirm_token` bound to those exact parameters. Inspect the preview and re-call with `dry_run: false` + `confirm_token` to execute. Other actions in a test sandbox, and connection tests that stay on this computer, run at once. Private keys and passwords are not returned."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_schemas() })),
        "tools/call" => {
            let tool_name = req.params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let outcome = invoke_tool(state, tool_name, args).await;
            let text = serde_json::to_string_pretty(&outcome.payload).unwrap_or_else(|_| "{}".into());
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": outcome.payload,
                "isError": !outcome.ok
            }))
        }
        "resources/list" => Ok(json!({ "resources": mcp_resources_catalog() })),
        "resources/read" => {
            let uri = req.params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            read_resource(state, uri)
        }
        "prompts/list" => Ok(json!({ "prompts": mcp_prompts_catalog() })),
        "prompts/get" => {
            let name = req.params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            get_prompt(name, &args)
        }
        _ => Err((-32601, format!("Method not found: {}", method))),
    };

    let resp_id = id.unwrap_or(Value::Null);
    match result {
        Ok(val) => Some(json!({ "jsonrpc": "2.0", "id": resp_id, "result": val })),
        Err((code, msg)) => Some(json!({
            "jsonrpc": "2.0",
            "id": resp_id,
            "error": { "code": code, "message": msg }
        })),
    }
}

pub struct ToolOutcome {
    pub ok: bool,
    pub mode: String,
    pub duration_ms: u64,
    pub payload: Value,
}

/// Executes any NORDGRID MCP tool with full safety guardrails, audit logging, and friendly hints.
pub async fn invoke_tool(state: &AppState, tool: &str, args: Value) -> ToolOutcome {
    let started = Instant::now();
    let (ok, mode, summary, payload) = match tool {
        "nordgrid_status" => tool_status(state),
        "nordgrid_explain" => tool_explain(state, &args),
        "nordgrid_list_partners" => tool_list_partners(state, &args),
        "nordgrid_setup_partner" => tool_setup_partner(state, &args),
        "nordgrid_get_exchange_sheet" => tool_exchange_sheet(state, &args),
        "nordgrid_validate_edi" => tool_validate_edi(&args),
        "nordgrid_send_document" => tool_send_document(state, &args).await,
        "nordgrid_test_connection" => tool_test_connection(state, &args).await,
        "nordgrid_inspect_messages" => tool_inspect_messages(state, &args).await,
        "nordgrid_certificates" => tool_certificates(state, &args),
        "nordgrid_audit_openas2" => tool_audit_openas2(state, &args),
        "nordgrid_tail_logs" => tool_tail_logs(state, &args),
        "nordgrid_sandbox" => tool_sandbox(state, &args).await,
        _ => (
            false,
            "ERROR".into(),
            format!("Unknown MCP tool '{}'", tool),
            json!({
                "error": format!("Unknown tool '{}'", tool),
                "available_tools": mcp_tool_summary_list().iter().filter_map(|t| t.get("name").and_then(|n| n.as_str())).collect::<Vec<_>>()
            }),
        ),
    };

    let duration_ms = started.elapsed().as_millis() as u64;
    state.mcp.record_call(McpCallAudit {
        id: Uuid::now_v7().to_string(),
        timestamp: Utc::now(),
        tool: tool.to_string(),
        mode: mode.clone(),
        ok,
        duration_ms,
        summary: summary.clone(),
    });
    if ok {
        state.logs.info(
            "MCP",
            "nordgrid::mcp",
            None,
            format!("[{}] {} ({}ms) — {}", mode, tool, duration_ms, summary),
        );
    } else {
        state.logs.warn(
            "MCP",
            "nordgrid::mcp",
            None,
            format!("[{}] {} ({}ms) — {}", mode, tool, duration_ms, summary),
        );
    }

    ToolOutcome {
        ok,
        mode,
        duration_ms,
        payload,
    }
}

// =========================================================================
// INDIVIDUAL TOOLS
// =========================================================================

fn tool_status(state: &AppState) -> (bool, String, String, Value) {
    let conns = state.db.list_connections().unwrap_or_default();
    let certs = state.db.list_certificates().unwrap_or_default();
    let msgs = state.db.list_messages(&Default::default()).unwrap_or_default();
    let guide = build_guide_payload(&state.db, state.mcp.call_count());

    let partners_brief: Vec<Value> = conns
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "name": c.name,
                "protocol": c.protocol.as_str(),
                "enabled": c.enabled,
                "is_loopback": is_loopback_conn(c),
                "local_id": c.local_id,
                "remote_id": c.remote_id,
                "endpoint": endpoint_for_logs(&c.endpoint_url)
            })
        })
        .collect();

    let certs_brief: Vec<Value> = certs
        .iter()
        .map(|c| {
            json!({
                "alias": c.alias,
                "kind": c.kind,
                "algorithm": c.algorithm,
                "days_remaining": c.days_remaining
            })
        })
        .collect();

    let delivered = msgs.iter().filter(|m| m.status.as_str() == "DELIVERED").count();
    let failed = msgs.iter().filter(|m| m.status.as_str() == "FAILED").count();

    let payload = json!({
        "status": "HEALTHY",
        "version": env!("CARGO_PKG_VERSION"),
        "platform": format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "listeners": state.listeners,
        "counts": {
            "total_messages": msgs.len(),
            "delivered": delivered,
            "failed": failed,
            "partners": conns.len(),
            "certificates": certs.len(),
        },
        "partners": partners_brief,
        "certificates": certs_brief,
        "setup_checklist": guide["setup_steps"],
        "agent_tips": [
            "Use exact `id` or `name` from `partners` above when calling send/test/exchange-sheet tools.",
            "Tools that change partners or certificates, or send documents to partners, preview first (`dry_run: true`) and give you a single-use `confirm_token`. Sandbox actions other than reset and promote run at once unless you pass `dry_run: true`.",
            "Call `nordgrid_explain` for plain-English guides on AS2, SFTP, OFTP2, certs, or EDI."
        ]
    });
    (
        true,
        "READ".into(),
        format!("{} partners, {} msgs, {} certs", conns.len(), msgs.len(), certs.len()),
        payload,
    )
}

fn tool_explain(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let topic = args.get("topic").and_then(|v| v.as_str()).unwrap_or("overview");
    let body = explain_topic(topic, &state.db);
    (true, "READ".into(), format!("Explained topic '{}'", topic), body)
}

fn tool_list_partners(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let proto_filter = args
        .get("protocol")
        .and_then(|v| v.as_str())
        .map(|s| s.to_uppercase());
    let conns = state.db.list_connections().unwrap_or_default();
    let items: Vec<Value> = conns
        .into_iter()
        .filter(|c| proto_filter.as_deref().map(|p| p == c.protocol.as_str()).unwrap_or(true))
        .map(redact_connection)
        .collect();
    let count = items.len();
    (
        true,
        "READ".into(),
        format!("Listed {} partner connection(s)", count),
        json!({ "count": count, "partners": items }),
    )
}

fn tool_setup_partner(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let proto_str = args.get("protocol").and_then(|v| v.as_str()).unwrap_or("").trim().to_uppercase();
    if name.is_empty() || !matches!(proto_str.as_str(), "AS2" | "SFTP" | "OFTP2") {
        return (
            false,
            "ERROR".into(),
            "Missing or invalid name/protocol".into(),
            json!({
                "error": "Both `name` (non-empty) and `protocol` ('AS2', 'SFTP', or 'OFTP2') are required.",
                "example": {
                    "name": "Fjordmart Production",
                    "protocol": "AS2",
                    "local_id": "NORDGRID_SE",
                    "remote_id": "FJORDMART_PROD",
                    "endpoint_url": "https://as2.fjordmart.example/as2",
                    "local_cert_alias": "nordgrid-local",
                    "partner_cert_alias": "demo-partner",
                    "dry_run": true
                }
            }),
        );
    }

    let protocol = Protocol::parse(&proto_str);
    // Strict exact match by id or exact case-insensitive name so creating "Fjordmart" never overwrites "Fjordmart Retail Direct"
    let existing = find_connection_exact(state, args.get("id").and_then(|v| v.as_str()), Some(&name));
    let action_label = if existing.is_some() { "UPDATE" } else { "CREATE" };

    let mut conn = existing
        .clone()
        .unwrap_or_else(|| PartnerConnection::new_default(name.clone(), protocol));
    conn.name = name.clone();
    conn.protocol = protocol;
    if let Some(d) = args.get("description").and_then(|v| v.as_str()) {
        conn.description = d.to_string();
    }
    if let Some(e) = args.get("enabled").and_then(|v| v.as_bool()) {
        conn.enabled = e;
    }
    if let Some(v) = args.get("local_id").and_then(|v| v.as_str()) {
        conn.local_id = v.to_string();
    }
    if let Some(v) = args.get("remote_id").and_then(|v| v.as_str()) {
        conn.remote_id = v.to_string();
    }
    if let Some(v) = args.get("endpoint_url").and_then(|v| v.as_str()) {
        conn.endpoint_url = v.to_string();
    }
    if let Some(v) = args.get("local_cert_alias").and_then(|v| v.as_str()) {
        conn.local_cert_alias = Some(v.to_string());
    }
    if let Some(v) = args.get("partner_cert_alias").and_then(|v| v.as_str()) {
        conn.partner_cert_alias = Some(v.to_string());
    }
    if let Some(v) = args.get("partner_fallback_cert_alias").and_then(|v| v.as_str()) {
        conn.partner_fallback_cert_alias = Some(v.to_string());
    }
    if let Some(v) = args.get("sftp_host").and_then(|v| v.as_str()) {
        conn.sftp_host = Some(v.to_string());
        if conn.endpoint_url.is_empty() {
            conn.endpoint_url = format!("sftp://{}:{}", v, conn.sftp_port.unwrap_or(2222));
        }
    }
    if let Some(v) = args.get("sftp_port").and_then(|v| v.as_u64()) {
        conn.sftp_port = Some(v as u16);
    }
    if let Some(v) = args.get("sftp_username").and_then(|v| v.as_str()) {
        conn.sftp_username = Some(v.to_string());
    }
    if let Some(v) = args.get("sftp_password").and_then(|v| v.as_str()) {
        conn.sftp_password = Some(v.to_string());
    }
    if let Some(v) = args.get("sftp_public_key").and_then(|v| v.as_str()) {
        conn.sftp_public_key = Some(v.to_string());
    }
    if let Some(v) = args.get("sftp_require_pubkey").and_then(|v| v.as_bool()) {
        conn.sftp_require_pubkey = v;
    }
    if let Some(arr) = args.get("sftp_allowed_ips").and_then(|v| v.as_array()) {
        let raw_ips: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
        match validate_allowlist(&raw_ips) {
            Ok(norm) => conn.sftp_allowed_ips = norm,
            Err(e) => {
                return (
                    false,
                    "BLOCKED".into(),
                    format!("Invalid sftp_allowed_ips: {}", e),
                    json!({ "status": "VALIDATION_FAILED", "error": e, "example": ["195.67.12.40/32", "127.0.0.1/32"] }),
                );
            }
        }
    }
    if let Some(v) = args.get("oftp2_host").and_then(|v| v.as_str()) {
        conn.oftp2_host = Some(v.to_string());
        if conn.endpoint_url.is_empty() {
            conn.endpoint_url = format!("oftp2://{}:{}", v, conn.oftp2_port.unwrap_or(6619));
        }
    }
    if let Some(v) = args.get("oftp2_port").and_then(|v| v.as_u64()) {
        conn.oftp2_port = Some(v as u16);
    }
    if let Some(v) = args.get("oftp2_local_ssid").and_then(|v| v.as_str()) {
        conn.oftp2_local_ssid = Some(v.to_string());
    }
    if let Some(v) = args.get("oftp2_remote_ssid").and_then(|v| v.as_str()) {
        conn.oftp2_remote_ssid = Some(v.to_string());
    }
    if let Some(v) = args.get("oftp2_use_tls").and_then(|v| v.as_bool()) {
        conn.oftp2_use_tls = v;
    }
    if let Some(v) = args.get("oftp2_password").and_then(|v| v.as_str()) {
        conn.oftp2_password = Some(v.to_string());
    }

    // Strict validation & helpful self-healing suggestions!
    let certs = state.db.list_certificates().unwrap_or_default();
    let cert_aliases: Vec<String> = certs.iter().map(|c| c.alias.clone()).collect();
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    match protocol {
        Protocol::As2 => {
            if conn.endpoint_url.trim().is_empty() {
                errors.push("AS2 requires `endpoint_url` (e.g. https://as2.partner.example/as2 or http://127.0.0.1:10080/as2).".to_string());
            }
            if let Some(ref a) = conn.local_cert_alias {
                if !cert_aliases.contains(a) {
                    errors.push(format!("local_cert_alias '{}' not found. Available certs: {:?}", a, cert_aliases));
                }
            }
            if let Some(ref a) = conn.partner_cert_alias {
                if !cert_aliases.contains(a) {
                    errors.push(format!("partner_cert_alias '{}' not found. Available certs: {:?}", a, cert_aliases));
                }
            }
            if conn.endpoint_url.starts_with("http://") && !is_loopback_conn(&conn) {
                warnings.push("Plain HTTP endpoint detected for an external AS2 partner — strongly prefer HTTPS in production.".into());
            }
        }
        Protocol::Sftp => {
            if conn.sftp_host.as_deref().unwrap_or("").is_empty() {
                errors.push("SFTP requires `sftp_host` (e.g. 127.0.0.1 or sftp.partner.example).".to_string());
            }
            if conn.sftp_username.as_deref().unwrap_or("").is_empty() {
                errors.push("SFTP requires `sftp_username`.".to_string());
            }
            if conn.sftp_public_key.is_none() && conn.sftp_require_pubkey {
                warnings.push("No `sftp_public_key`, so this partner cannot log in to our SFTP server yet. Password login is off unless you set `sftp_require_pubkey: false`.".into());
            }
        }
        Protocol::Oftp2 => {
            if conn.oftp2_host.as_deref().unwrap_or("").is_empty() {
                errors.push("OFTP2 requires `oftp2_host` (e.g. 127.0.0.1 or oftp2.partner.example).".to_string());
            }
            if conn.oftp2_local_ssid.as_deref().unwrap_or("").is_empty()
                || conn.oftp2_remote_ssid.as_deref().unwrap_or("").is_empty()
            {
                errors.push("OFTP2 requires both `oftp2_local_ssid` and `oftp2_remote_ssid`.".to_string());
            }
            if conn.oftp2_password.as_deref().unwrap_or("").is_empty() {
                warnings.push("No session password, so no transfer works yet. A person sets the one agreed with the partner in the dashboard.".into());
            }
            if !conn.oftp2_use_tls {
                warnings.push("TLS is off for this partner.".into());
            }
        }
    }

    if !errors.is_empty() {
        return (
            false,
            "BLOCKED".into(),
            format!("Validation failed for '{}'", name),
            json!({
                "status": "VALIDATION_FAILED",
                "errors": errors,
                "warnings": warnings,
                "available_certificates": cert_aliases,
                "hint": "Fix the validation errors above and retry with dry_run=true."
            }),
        );
    }

    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
    let token = args.get("confirm_token").and_then(|v| v.as_str());

    if dry_run || token.is_none() {
        let issued = state.mcp.issue_token("nordgrid_setup_partner", args);
        let note = if !dry_run && token.is_none() {
            "Safety guardrail: dry_run=false requires a confirm_token from a preview first. Preview generated below."
        } else {
            "DRY_RUN_PREVIEW — zero database changes made."
        };
        return (
            true,
            "DRY_RUN".into(),
            format!("Previewed {} {} partner '{}'", action_label, proto_str, name),
            json!({
                "mode": "DRY_RUN_PREVIEW",
                "note": note,
                "planned_action": action_label,
                "connection_preview": redact_connection(conn),
                "warnings": warnings,
                "security_defaults_enforced": {
                    "sign_alg": "sha-256",
                    "encrypt_alg": "aes256-cbc",
                    "signed_receipt_required": true
                },
                "confirm_token": issued,
                "to_execute": format!("Re-call `nordgrid_setup_partner` with the exact same arguments plus `dry_run: false` and `confirm_token: \"{}\"`.", issued)
            }),
        );
    }

    if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_setup_partner", args) {
        return (
            false,
            "BLOCKED".into(),
            err.clone(),
            json!({ "status": "CONFIRM_TOKEN_REJECTED", "error": err }),
        );
    }

    conn.updated_at = Utc::now();
    match state.db.upsert_connection(&conn) {
        Ok(()) => (
            true,
            "EXECUTED".into(),
            format!("{} partner '{}' ({})", action_label, conn.name, conn.protocol.as_str()),
            json!({
                "mode": "EXECUTED",
                "action": action_label,
                "connection": redact_connection(conn.clone()),
                "next_steps": [
                    format!("Call `nordgrid_get_exchange_sheet` with connection_id='{}' to share your setup parameters with the partner.", conn.id),
                    "Call `nordgrid_test_connection` or `nordgrid_send_document` (dry_run=true) to verify delivery."
                ]
            }),
        ),
        Err(e) => (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
    }
}

fn tool_exchange_sheet(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let cid = args.get("connection_id").and_then(|v| v.as_str());
    let pname = args.get("partner_name").and_then(|v| v.as_str());
    let Some(conn) = find_connection(state, cid, pname) else {
        return missing_partner_error(state, cid.or(pname).unwrap_or(""));
    };

    let local_cert_pem = conn
        .local_cert_alias
        .as_deref()
        .and_then(|a| state.db.get_certificate_by_alias(a).ok().flatten())
        .map(|c| c.pem_cert);
    let ssh_host_pub = state
        .db
        .get_certificate_by_alias("nordgrid-sftp-host")
        .ok()
        .flatten()
        .map(|c| c.pem_cert);

    let sheet = match conn.protocol {
        Protocol::As2 => json!({
            "protocol": "AS2 1.2 (RFC 4130 / RFC 5402)",
            "connection_name": conn.name,
            "our_as2_id": conn.local_id,
            "your_as2_id": conn.remote_id,
            "our_as2_endpoint_url": "https://<your-domain>/as2 (local dev: http://127.0.0.1:10080/as2)",
            "encryption": conn.encrypt_alg,
            "signing_micalg": conn.sign_alg,
            "compression": if conn.compress { "ZLIB (compress-before-sign)" } else { "None" },
            "mdn_mode": format!("{} ({})", conn.mdn_mode, if conn.mdn_signed { "Signed" } else { "Unsigned" }),
            "our_public_certificate_pem": local_cert_pem,
            "human_instructions": "Send this sheet and the public PEM certificate above to your trading partner's EDI team. Never share your private key."
        }),
        Protocol::Sftp => json!({
            "protocol": "SFTP (SSH File Transfer)",
            "connection_name": conn.name,
            "sftp_host": conn.sftp_host.unwrap_or_else(|| "127.0.0.1".into()),
            "sftp_port": conn.sftp_port.unwrap_or(2222),
            "username": conn.sftp_username,
            "upload_directory": conn.sftp_inbound_dir,
            "download_directory": conn.sftp_outbound_dir,
            "atomic_upload_rule": "Upload as <file>.tmp then RENAME to <file>",
            "server_host_public_key": ssh_host_pub,
            "human_instructions": "Share host, port, username, directories, and server host public key with your partner. Ask for their SSH public key for passwordless auth."
        }),
        Protocol::Oftp2 => json!({
            "protocol": "OFTP2 (RFC 5024 Odette)",
            "connection_name": conn.name,
            "oftp2_host": conn.oftp2_host.unwrap_or_else(|| "127.0.0.1".into()),
            "oftp2_port": conn.oftp2_port.unwrap_or(6619),
            "our_ssid": conn.oftp2_local_ssid,
            "your_ssid": conn.oftp2_remote_ssid,
            "signed_eerp": conn.oftp2_sign_eerp,
            "our_public_certificate_pem": local_cert_pem,
            "human_instructions": "Exchange Odette SSID codes, port 6619 access, and public X.509 certificates with your OEM/industrial partner."
        }),
    };
    (true, "READ".into(), format!("Generated exchange sheet for '{}'", conn.name), sheet)
}

fn tool_validate_edi(args: &Value) -> (bool, String, String, Value) {
    let payload = if let Some(tpl) = args.get("template").and_then(|v| v.as_str()) {
        match resolve_template(tpl, "PREFLIGHT-001") {
            Some((_, _, p)) => p,
            None => {
                return (
                    false,
                    "ERROR".into(),
                    format!("Unknown template '{}'", tpl),
                    json!({
                        "error": format!("Unknown template '{}'", tpl),
                        "valid_templates": ["edifact_orders", "edifact_desadv", "peppol_invoice", "x12_850", "finvoice"]
                    }),
                )
            }
        }
    } else {
        args.get("payload").and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let ct = args.get("content_type").and_then(|v| v.as_str()).unwrap_or("application/EDIFACT");
    let report = preflight_validate_payload(&payload, ct);
    let ok = report.get("valid").and_then(|v| v.as_bool()).unwrap_or(false);
    (
        ok,
        "READ".into(),
        format!(
            "Validated {} {} (valid={})",
            report["parsed"]["doc_format"].as_str().unwrap_or("?"),
            report["parsed"]["doc_type"].as_str().unwrap_or("?"),
            ok
        ),
        report,
    )
}

async fn tool_send_document(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let cid = args.get("connection_id").and_then(|v| v.as_str());
    let pname = args.get("partner_name").and_then(|v| v.as_str());
    let Some(conn) = find_connection(state, cid, pname) else {
        return missing_partner_error(state, cid.or(pname).unwrap_or(""));
    };
    if !conn.enabled {
        return (
            false,
            "BLOCKED".into(),
            format!("Connection '{}' is disabled", conn.name),
            json!({
                "status": "CONNECTION_DISABLED",
                "error": format!("Connection '{}' is disabled — enable it before sending live traffic.", conn.name),
                "connection_id": conn.id,
            }),
        );
    }

    let doc_num = format!("AI-{}", &Uuid::new_v4().to_string()[..6].to_uppercase());
    let (default_fname, default_ct, payload) =
        if let Some(tpl) = args.get("template").and_then(|v| v.as_str()) {
            match resolve_template(tpl, &doc_num) {
                Some(t) => t,
                None => {
                    return (
                        false,
                        "ERROR".into(),
                        format!("Unknown template '{}'", tpl),
                        json!({
                            "error": format!("Unknown template '{}'", tpl),
                            "valid_templates": ["edifact_orders", "edifact_desadv", "peppol_invoice", "x12_850", "finvoice"]
                        }),
                    );
                }
            }
        } else {
            let raw = args.get("payload").and_then(|v| v.as_str()).unwrap_or("").to_string();
            ("document.edi".into(), "application/EDIFACT".into(), raw)
        };

    let filename = args
        .get("filename")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&default_fname)
        .to_string();
    let content_type = args
        .get("content_type")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&default_ct)
        .to_string();

    // Always preflight-validate EDI before touching the wire!
    let preflight = preflight_validate_payload(&payload, &content_type);
    if !preflight["valid"].as_bool().unwrap_or(false) {
        return (
            false,
            "BLOCKED".into(),
            "Refused to send invalid/empty EDI payload".into(),
            json!({
                "status": "PREFLIGHT_REJECTED",
                "reason": "Payload failed EDI preflight validation. Fix the document or use a built-in `template`.",
                "validation": preflight
            }),
        );
    }

    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
    let token = args.get("confirm_token").and_then(|v| v.as_str());

    if dry_run || token.is_none() {
        let issued = state.mcp.issue_token("nordgrid_send_document", args);
        let note = if !dry_run && token.is_none() {
            "Safety guardrail: sending a document requires a confirm_token from dry_run preview first. Zero bytes transmitted."
        } else {
            "DRY_RUN_PREVIEW — zero bytes transmitted over the network."
        };
        return (
            true,
            "DRY_RUN".into(),
            format!("Dry-run validated '{}' -> '{}' ({})", filename, conn.name, conn.protocol.as_str()),
            json!({
                "mode": "DRY_RUN_PREVIEW",
                "note": note,
                "target_partner": {
                    "id": conn.id,
                    "name": conn.name,
                    "protocol": conn.protocol.as_str(),
                    "endpoint": endpoint_for_logs(&conn.endpoint_url),
                    "is_loopback": is_loopback_conn(&conn),
                    "security": match conn.protocol {
                        Protocol::As2 => format!("ZLIB + CMS Sign ({}) + Encrypt ({}) + Signed {} MDN", conn.sign_alg, conn.encrypt_alg, conn.mdn_mode),
                        Protocol::Sftp => format!("SSH-2 SFTP atomic rename into {}", conn.sftp_inbound_dir),
                        Protocol::Oftp2 => format!("RFC 5024 OFTP2 + CMS + Signed EERP={}", conn.oftp2_sign_eerp),
                    }
                },
                "document": {
                    "filename": filename,
                    "content_type": content_type,
                    "bytes": payload.len(),
                    "preflight": preflight
                },
                "confirm_token": issued,
                "to_execute": format!("Re-call `nordgrid_send_document` with the exact same arguments plus `dry_run: false` and `confirm_token: \"{}\"`.", issued)
            }),
        );
    }

    if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_send_document", args) {
        return (
            false,
            "BLOCKED".into(),
            err.clone(),
            json!({ "status": "CONFIRM_TOKEN_REJECTED", "error": err }),
        );
    }

    let res = if let Some(ref worker) = state.worker {
        worker
            .send_detached(conn.clone(), filename.clone(), content_type.clone(), payload.as_bytes().to_vec())
            .await
    } else {
        match conn.protocol {
            Protocol::As2 => state.as2.send_message(&conn, &filename, &content_type, payload.as_bytes()).await,
            Protocol::Sftp => state.sftp.send_message(&conn, &filename, &content_type, payload.as_bytes()).await,
            Protocol::Oftp2 => state.oftp2.send_message(&conn, &filename, &content_type, payload.as_bytes()).await,
        }
    };

    match res {
        Ok(rec) => (
            true,
            "EXECUTED".into(),
            format!("Sent '{}' via {} -> {:?} (receipt={:?})", filename, conn.protocol.as_str(), rec.status, rec.receipt_status),
            json!({
                "mode": "EXECUTED",
                "message": rec,
                "next_steps": [
                    format!("Call `nordgrid_inspect_messages` with id='{}' to read the full signed receipt & hash manifest.", rec.id)
                ]
            }),
        ),
        Err(e) => (
            false,
            "ERROR".into(),
            format!("Wire send failed: {}", e),
            json!({ "error": e.to_string(), "hint": "Call `nordgrid_tail_logs` with protocol='AS2'|'SFTP'|'OFTP2' to inspect wire diagnostics." }),
        ),
    }
}

async fn tool_test_connection(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let cid = args.get("connection_id").and_then(|v| v.as_str());
    let pname = args.get("partner_name").and_then(|v| v.as_str());
    let Some(conn) = find_connection(state, cid, pname) else {
        return missing_partner_error(state, cid.or(pname).unwrap_or(""));
    };
    if !conn.enabled {
        return (
            false,
            "BLOCKED".into(),
            format!("Connection '{}' is disabled", conn.name),
            json!({
                "status": "CONNECTION_DISABLED",
                "error": format!("Connection '{}' is disabled — enable it before sending live traffic.", conn.name),
                "connection_id": conn.id,
            }),
        );
    }

    // Guardrail: external non-loopback partners REQUIRE dry_run + confirm_token!
    if !is_loopback_conn(&conn) {
        let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
        let token = args.get("confirm_token").and_then(|v| v.as_str());
        if dry_run || token.is_none() {
            let issued = state.mcp.issue_token("nordgrid_test_connection", args);
            return (
                true,
                "DRY_RUN".into(),
                format!("Guardrail paused test to external partner '{}'", conn.name),
                json!({
                    "mode": "DRY_RUN_PREVIEW",
                    "note": format!("'{}' points to an EXTERNAL endpoint ({}), not localhost. Confirm explicitly before sending a test EDI document to an external partner.", conn.name, endpoint_for_logs(&conn.endpoint_url)),
                    "confirm_token": issued,
                    "to_execute": format!("Re-call `nordgrid_test_connection` with `dry_run: false` and `confirm_token: \"{}\"`.", issued)
                }),
            );
        }
        if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_test_connection", args) {
            return (false, "BLOCKED".into(), err.clone(), json!({ "error": err }));
        }
    }

    if args.get("dry_run").and_then(|v| v.as_bool()) == Some(true) {
        return (
            true,
            "DRY_RUN".into(),
            format!("Preview of a test to '{}', nothing was sent", conn.name),
            json!({
                "mode": "DRY_RUN_PREVIEW",
                "connection_id": conn.id,
                "to_execute": "Re-call `nordgrid_test_connection` with the same arguments and `dry_run: false`. This connection stays on this computer and needs no confirm_token."
            }),
        );
    }

    let doc_num = format!("TEST-{}", &Uuid::new_v4().to_string()[..6].to_uppercase());
    let (fname, ct, payload) = match conn.protocol {
        Protocol::As2 => (format!("{}_ORDERS.edi", doc_num), "application/EDIFACT", sample_edifact_orders(&doc_num)),
        Protocol::Sftp => (format!("{}_PEPPOL_INVOICE.xml", doc_num), "application/xml", sample_peppol_invoice(&doc_num)),
        Protocol::Oftp2 => (format!("{}_DESADV.edi", doc_num), "application/EDIFACT", sample_edifact_desadv(&doc_num)),
    };

    let res = match conn.protocol {
        Protocol::As2 => state.as2.send_message(&conn, &fname, ct, payload.as_bytes()).await,
        Protocol::Sftp => state.sftp.send_message(&conn, &fname, ct, payload.as_bytes()).await,
        Protocol::Oftp2 => state.oftp2.send_message(&conn, &fname, ct, payload.as_bytes()).await,
    };

    match res {
        Ok(rec) => (
            true,
            "EXECUTED".into(),
            format!("Live {} test -> {:?} ({:?})", conn.protocol.as_str(), rec.status, rec.receipt_status),
            json!({
                "mode": "EXECUTED",
                "loopback_fast_path": is_loopback_conn(&conn),
                "message": rec
            }),
        ),
        Err(e) => (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
    }
}

async fn tool_inspect_messages(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    if let Some(id) = args.get("id").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        let rec = match state.db.get_message(id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                // Also support lookup by RFC Message-ID
                let all = state.db.list_messages(&Default::default()).unwrap_or_default();
                match all.into_iter().find(|m| m.message_id == id) {
                    Some(r) => r,
                    None => {
                        return (
                            false,
                            "ERROR".into(),
                            format!("Message '{}' not found", id),
                            json!({ "error": format!("Message '{}' not found. Call `nordgrid_inspect_messages` without `id` to list recent message IDs.", id) }),
                        );
                    }
                }
            }
            Err(e) => return (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
        };

        let events = state.db.list_events(&rec.id).unwrap_or_default();
        let (files, _turn) = crate::api::read_document(&state.vault, rec.vault_dir.as_deref(), rec.payload_size, ["payload.bin", "signed_receipt.bin", "manifest.json"]).await;
        let document_error = files.as_ref().err().map(|e| format!("{e:#}"));
        let [payload_bytes, receipt_bytes, manifest] = files.unwrap_or_default();
        let manifest_val = manifest.and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let document = payload_bytes.map(|b| Document::open(b.into(), &rec.content_type));
        let auto_contrl = document
            .as_ref()
            .filter(|d| d.summary.doc_format == "EDIFACT")
            .map(|d| generate_edifact_contrl(&d.summary));
        let parsed = document
            .as_ref()
            .map(|d| document_preview(d, &format!("GET /api/messages/{}/payload returns the full document.", rec.id)));
        let receipt_text = receipt_bytes.as_deref().map(|b| String::from_utf8_lossy(b).to_string());
        let diagnosis = if rec.status.as_str() == "FAILED" {
            Some(diagnose_failure(rec.error_message.as_deref().unwrap_or("")))
        } else {
            None
        };

        let mut answer = json!({
            "record": rec,
            "events": events,
            "auto_contrl": auto_contrl,
            "signed_receipt_text": receipt_text,
            "evidence_manifest": manifest_val,
            "document_error": document_error,
            "plain_english_diagnosis": diagnosis
        });
        // Moved in, because json! would copy it.
        answer["parsed_preview"] = parsed.unwrap_or_default();
        return (
            true,
            "READ".into(),
            format!("Inspected {} {} ({:?})", rec.protocol.as_str(), rec.doc_type, rec.status),
            answer,
        );
    }

    let filter = MessageFilter {
        protocol: args.get("protocol").and_then(|v| v.as_str()).map(|s| s.to_uppercase()),
        direction: args.get("direction").and_then(|v| v.as_str()).map(|s| s.to_uppercase()),
        status: args.get("status").and_then(|v| v.as_str()).map(|s| s.to_uppercase()),
        query: args.get("query").and_then(|v| v.as_str()).map(|s| s.to_string()),
        limit: Some(args.get("limit").and_then(|v| v.as_i64()).unwrap_or(20).clamp(1, 100)),
    };
    let _turn = search_turn(&filter).await;
    match state.db.list_messages(&filter) {
        Ok(list) => {
            let count = list.len();
            (
                true,
                "READ".into(),
                format!("Returned {} message(s)", count),
                json!({ "count": count, "messages": list }),
            )
        }
        Err(e) => (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
    }
}

fn tool_certificates(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("list").to_lowercase();
    match action.as_str() {
        "list" => {
            let certs: Vec<_> = state
                .db
                .list_certificates()
                .unwrap_or_default()
                .into_iter()
                .map(|c| c.redacted())
                .collect();
            let expiring: Vec<_> = certs
                .iter()
                .filter(|c| c.days_remaining.map(|d| d <= 30).unwrap_or(false))
                .map(|c| c.alias.clone())
                .collect();
            (
                true,
                "READ".into(),
                format!("Listed {} certificate(s)/key(s) (private keys redacted)", certs.len()),
                json!({
                    "count": certs.len(),
                    "expiring_within_30_days": expiring,
                    "private_keys_exposed": false,
                    "certificates": certs
                }),
            )
        }
        "generate" => {
            let alias = args.get("alias").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let alg = args.get("algorithm").and_then(|v| v.as_str()).unwrap_or("rsa").to_lowercase();
            if alias.is_empty() {
                return (false, "ERROR".into(), "Missing alias".into(), json!({ "error": "`alias` is required (e.g. 'partner-fjordmart-2027')." }));
            }
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let token = args.get("confirm_token").and_then(|v| v.as_str());
            if dry_run || token.is_none() {
                let issued = state.mcp.issue_token("nordgrid_certificates", args);
                return (
                    true,
                    "DRY_RUN".into(),
                    format!("Previewed generating {} key '{}'", alg, alias),
                    json!({
                        "mode": "DRY_RUN_PREVIEW",
                        "planned": {
                            "action": "generate",
                            "alias": alias,
                            "algorithm": alg,
                            "validity_days": args.get("validity_days").and_then(|v| v.as_i64()).unwrap_or(730),
                            "private_key_handling": "Generated inside SQLite vault; private key is NEVER returned over MCP."
                        },
                        "confirm_token": issued,
                        "to_execute": format!("Re-call `nordgrid_certificates` with the exact same args plus `dry_run: false` and `confirm_token: \"{}\"`.", issued)
                    }),
                );
            }
            if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_certificates", args) {
                return (false, "BLOCKED".into(), err.clone(), json!({ "error": err }));
            }
            let cn = args
                .get("common_name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{}.nordgrid.local", alias));
            let org = args
                .get("organization")
                .and_then(|v| v.as_str())
                .unwrap_or("NORDGRID Sovereign Gateway");
            let days = args.get("validity_days").and_then(|v| v.as_i64()).unwrap_or(730);
            let kind = args.get("kind").and_then(|v| v.as_str());
            let generated = match alg.as_str() {
                "ecdsa" | "p256" => generate_x509_ecdsa(&alias, &cn, org, days, kind.unwrap_or("x509_local")),
                "ssh" | "ssh_ed25519" | "ed25519" => generate_ssh_ed25519(&alias, kind.unwrap_or("ssh_partner"), &cn),
                _ => generate_x509_rsa(&alias, &cn, org, days, kind.unwrap_or("x509_local")),
            };
            match generated {
                Ok(rec) => {
                    if let Err(e) = state.db.upsert_certificate(&rec) {
                        return (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() }));
                    }
                    (
                        true,
                        "EXECUTED".into(),
                        format!("Generated {} '{}'", rec.algorithm, rec.alias),
                        json!({ "mode": "EXECUTED", "certificate": rec.redacted() }),
                    )
                }
                Err(e) => (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
            }
        }
        "import" => {
            let alias = args.get("alias").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let pem_cert = args.get("pem_cert").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            let kind = args.get("kind").and_then(|v| v.as_str()).unwrap_or("x509_partner");
            if alias.is_empty() || pem_cert.is_empty() {
                return (
                    false,
                    "ERROR".into(),
                    "Missing alias or pem_cert".into(),
                    json!({ "error": "Import requires `alias` and `pem_cert` (public X.509 PEM or ssh-ed25519/ssh-rsa public key). Never pass private keys over MCP." }),
                );
            }
            // Refuse private key blocks over MCP for safety!
            if pem_cert.contains("PRIVATE KEY") {
                return (
                    false,
                    "BLOCKED".into(),
                    "Refused private key material in MCP import".into(),
                    json!({ "error": "Security guardrail: private keys must NOT be passed through LLM/MCP context. Import only PUBLIC certificates via MCP, or use `action: 'generate'` to mint keys directly inside the vault." }),
                );
            }
            let parsed = if kind == "ssh_partner" || pem_cert.starts_with("ssh-") {
                parse_ssh_public_key(&alias, &pem_cert)
            } else {
                parse_x509_pem(&alias, kind, &pem_cert, None)
            };
            let rec = match parsed {
                Ok(r) => r,
                Err(e) => return (false, "ERROR".into(), e.to_string(), json!({ "error": format!("Invalid certificate/SSH key: {}", e) })),
            };
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let token = args.get("confirm_token").and_then(|v| v.as_str());
            if dry_run || token.is_none() {
                let issued = state.mcp.issue_token("nordgrid_certificates", args);
                return (
                    true,
                    "DRY_RUN".into(),
                    format!("Validated import for public cert '{}'", alias),
                    json!({
                        "mode": "DRY_RUN_PREVIEW",
                        "parsed_certificate": rec.redacted(),
                        "confirm_token": issued,
                        "to_execute": format!("Re-call `nordgrid_certificates` with `dry_run: false` and `confirm_token: \"{}\"`.", issued)
                    }),
                );
            }
            if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_certificates", args) {
                return (false, "BLOCKED".into(), err.clone(), json!({ "error": err }));
            }
            match state.db.upsert_certificate(&rec) {
                Ok(()) => (
                    true,
                    "EXECUTED".into(),
                    format!("Imported public cert '{}'", rec.alias),
                    json!({ "mode": "EXECUTED", "certificate": rec.redacted() }),
                ),
                Err(e) => (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
            }
        }
        _ => (
            false,
            "ERROR".into(),
            format!("Invalid action '{}'", action),
            json!({ "error": "`action` must be 'list', 'generate', or 'import'." }),
        ),
    }
}

fn tool_audit_openas2(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let report = if let Some(xml) = args.get("partnerships_xml").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
        parse_openas2_xml(xml, args.get("config_xml").and_then(|v| v.as_str()))
    } else {
        let Some(dir) = args.get("config_dir").and_then(|v| v.as_str()) else {
            return (false, "ERROR".into(), "Missing partnerships_xml".into(), json!({ "error": "Give `partnerships_xml` or `config_dir`." }));
        };
        let rel_path = PathBuf::from(dir);
        let safe_components = !rel_path.is_absolute()
            && rel_path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)));
        if !safe_components {
            return (
                false,
                "BLOCKED".into(),
                "Rejected unsafe config_dir path".into(),
                json!({ "error": "Absolute paths, drive prefixes, and '..' traversal are disallowed over MCP; pass `partnerships_xml` directly or use a relative workspace path." }),
            );
        }
        let cwd_canon = match std::env::current_dir().and_then(std::fs::canonicalize) {
            Ok(p) => p,
            Err(e) => return (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
        };
        let target_canon = match std::fs::canonicalize(&rel_path) {
            Ok(p) if p.starts_with(&cwd_canon) => p,
            Ok(_) => {
                return (
                    false,
                    "BLOCKED".into(),
                    "Rejected config_dir escaping workspace".into(),
                    json!({ "error": "config_dir symlink resolves outside the current workspace." }),
                );
            }
            Err(e) => return (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
        };
        migrate_from_dir(&target_canon)
    };

    let rep = match report {
        Ok(r) => r,
        Err(e) => return (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
    };

    let apply = args.get("apply").and_then(|v| v.as_bool()).unwrap_or(false);
    if !apply {
        return (
            true,
            "READ".into(),
            format!("Audited {} OpenAS2 partnerships ({} security findings)", rep.partnerships_found, rep.security_findings.len()),
            json!({
                "mode": "AUDIT_ONLY",
                "partners_found": rep.partners_found,
                "partnerships_found": rep.partnerships_found,
                "security_findings": rep.security_findings,
                "converted_connections_preview": rep.imported_connections.iter().cloned().map(redact_connection).collect::<Vec<_>>()
            }),
        );
    }

    let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
    let token = args.get("confirm_token").and_then(|v| v.as_str());
    if dry_run || token.is_none() {
        let issued = state.mcp.issue_token("nordgrid_audit_openas2", args);
        return (
            true,
            "DRY_RUN".into(),
            format!("Dry-run OpenAS2 import ({} connections)", rep.imported_connections.len()),
            json!({
                "mode": "DRY_RUN_PREVIEW",
                "connections_to_import": rep.imported_connections.len(),
                "security_findings": rep.security_findings,
                "confirm_token": issued,
                "to_execute": format!("Re-call `nordgrid_audit_openas2` with `apply: true`, `dry_run: false`, and `confirm_token: \"{}\"`.", issued)
            }),
        );
    }
    if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_audit_openas2", args) {
        return (false, "BLOCKED".into(), err.clone(), json!({ "error": err }));
    }

    let mut imported = 0usize;
    let mut errors = Vec::new();
    for conn in &rep.imported_connections {
        let mut c = conn.clone();
        if let Ok(Some(existing)) = state.db.get_connection(&c.name) {
            c.id = existing.id;
        }
        match state.db.upsert_connection(&c) {
            Ok(()) => imported += 1,
            Err(e) => errors.push(format!("{}: {}", c.name, e)),
        }
    }
    (
        errors.is_empty(),
        "EXECUTED".into(),
        format!("Imported {} OpenAS2 connections ({} errors)", imported, errors.len()),
        json!({
            "mode": "EXECUTED",
            "imported_count": imported,
            "errors": errors,
            "security_findings": rep.security_findings
        }),
    )
}

fn tool_tail_logs(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let entries = state.logs.recent(
        args.get("level").and_then(|v| v.as_str()),
        args.get("protocol").and_then(|v| v.as_str()),
        args.get("query").and_then(|v| v.as_str()),
        args.get("limit").and_then(|v| v.as_u64()).unwrap_or(40).clamp(1, 200) as usize,
    );
    let count = entries.len();
    (
        true,
        "READ".into(),
        format!("Returned {} recent log lines", count),
        json!({ "count": count, "logs": entries }),
    )
}

// =========================================================================
// HELPERS, PREFLIGHT VALIDATION, RESOURCES, PROMPTS, DASHBOARD METADATA
// =========================================================================

fn find_connection_exact(state: &AppState, id: Option<&str>, name: Option<&str>) -> Option<PartnerConnection> {
    if let Some(cid) = id.filter(|s| !s.trim().is_empty()) {
        if let Ok(Some(c)) = state.db.get_connection(cid) {
            return Some(c);
        }
    }
    let needle = name?.trim().to_lowercase();
    if needle.is_empty() {
        return None;
    }
    state
        .db
        .list_connections()
        .ok()?
        .into_iter()
        .find(|c| c.id.to_lowercase() == needle || c.name.to_lowercase() == needle)
}

fn find_connection(state: &AppState, id: Option<&str>, name: Option<&str>) -> Option<PartnerConnection> {
    if let Some(cid) = id.filter(|s| !s.trim().is_empty()) {
        if let Ok(Some(c)) = state.db.get_connection(cid) {
            return Some(c);
        }
    }
    let conns = state.db.list_connections().ok()?;
    let needle = name.or(id)?.trim().to_lowercase();
    if needle.is_empty() {
        return None;
    }
    conns
        .iter()
        .find(|c| c.id.to_lowercase() == needle || c.name.to_lowercase() == needle)
        .or_else(|| {
            conns.iter().find(|c| {
                c.name.to_lowercase().contains(&needle)
                    || c.remote_id.to_lowercase() == needle
                    || c.protocol.as_str().to_lowercase() == needle
            })
        })
        .cloned()
}

fn missing_partner_error(state: &AppState, query: &str) -> (bool, String, String, Value) {
    let available: Vec<Value> = state
        .db
        .list_connections()
        .unwrap_or_default()
        .into_iter()
        .map(|c| json!({ "id": c.id, "name": c.name, "protocol": c.protocol.as_str() }))
        .collect();
    (
        false,
        "ERROR".into(),
        format!("Partner '{}' not found", query),
        json!({
            "error": format!("No partner matched '{}'. Pick one of the existing partners below:", query),
            "available_partners": available
        }),
    )
}

fn is_loopback_conn(conn: &PartnerConnection) -> bool {
    let ep = conn.endpoint_url.to_lowercase();
    let sftp_h = conn.sftp_host.as_deref().unwrap_or("").to_lowercase();
    let oftp_h = conn.oftp2_host.as_deref().unwrap_or("").to_lowercase();
    ep.contains("127.0.0.1")
        || ep.contains("localhost")
        || ep.contains("[::1]")
        || matches!(sftp_h.as_str(), "127.0.0.1" | "localhost" | "::1")
        || matches!(oftp_h.as_str(), "127.0.0.1" | "localhost" | "::1")
}

fn redact_connection(c: PartnerConnection) -> Value {
    let mut c = c.redacted();
    c.webhook_url = c.webhook_url.as_deref().map(url_for_logs);
    c.endpoint_url = endpoint_for_logs(&c.endpoint_url);
    c.async_mdn_url = c.async_mdn_url.as_deref().map(endpoint_for_logs);
    c.partner_async_mdn_url = c.partner_async_mdn_url.as_deref().map(endpoint_for_logs);
    let mut v = serde_json::to_value(&c).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("is_loopback".into(), json!(is_loopback_conn(&c)));
        obj.insert("secrets_redacted".into(), json!(true));
    }
    v
}

/// A larger document than this is not shown whole: an answer to an AI client is built in memory
/// twice, as data and as text, and is many times the document.
const PREVIEW_LIMIT: usize = 1024 * 1024;

/// The decoded document. When it is too large, `shortened` says what was left out and `full` where the rest is.
fn document_preview(document: &Document, full: &str) -> Value {
    let whole = document.payload_len() <= PREVIEW_LIMIT;
    let mut cut = false;
    let mut fits = |used: &mut usize, len: usize| {
        *used += len;
        let ok = whole || *used <= PREVIEW_LIMIT;
        cut |= !ok;
        ok
    };
    let (mut used, mut segments) = (0, Vec::new());
    for seg in document.segments() {
        if !fits(&mut used, seg.raw.len()) { break; }
        segments.push(json!(seg));
    }
    let (mut used, mut text) = (0, String::new());
    for piece in document.formatted_text() {
        if !fits(&mut used, piece.len()) { break; }
        text.push_str(&piece);
    }
    let mut preview = json!(document.summary);
    if cut {
        preview["shortened"] = json!({
            "note": format!("This document is {} bytes. decoded_segments and formatted_text hold only the first part of it, up to {} bytes each; every other field covers the full document. {}", document.payload_len(), PREVIEW_LIMIT, full),
            "decoded_segments_shown": segments.len(),
            "formatted_text_bytes_shown": text.len(),
        });
    }
    preview["decoded_segments"] = Value::Array(segments);
    preview["formatted_text"] = Value::String(text);
    preview
}

/// Reads the whole XML with a strict parser. It does not fetch anything that the document refers to.
fn check_well_formed(xml: &str) -> Result<(), String> {
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    roxmltree::Document::parse_with_options(xml, options).map(drop).map_err(|e| e.to_string())
}

pub fn preflight_validate_payload(payload: &str, content_type: &str) -> Value {
    let trimmed = without_bom(payload).trim_end();
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if trimmed.is_empty() {
        errors.push("Payload is empty — refusing to transmit zero bytes.".into());
    }
    let too_large = payload.len() > 60 * 1024 * 1024;
    if too_large {
        errors.push("Payload exceeds NORDGRID's 60 MiB safety ceiling.".into());
    }

    let document = Document::open(payload.as_bytes().into(), content_type);
    let parsed = &document.summary;

    match parsed.doc_format.as_str() {
        "EDIFACT" => {
            if !trimmed.contains("UNB+") {
                errors.push("EDIFACT interchange is missing mandatory UNB header segment.".into());
            }
            if !trimmed.contains("UNZ+") {
                errors.push("EDIFACT interchange is missing mandatory UNZ trailer segment.".into());
            }
            if !trimmed.contains("UNH+") || !trimmed.contains("UNT+") {
                warnings.push("Missing UNH/UNT message envelope — verify this is intentional.".into());
            }
        }
        "X12" | "ANSI_X12" => {
            if !trimmed.contains("IEA") {
                errors.push("ANSI X12 interchange starts with ISA but is missing closing IEA segment.".into());
            }
        }
        f if f.contains("XML") || f.contains("UBL") || f.contains("PEPPOL") || f.contains("FINVOICE") => {
            if !too_large && let Err(e) = check_well_formed(trimmed) {
                errors.push(format!("The XML is broken: {e}"));
            }
        }
        "JSON" => {
            if pretty_json(trimmed).is_none() {
                errors.push("JSON payload failed syntax parsing.".into());
            }
        }
        _ => {
            warnings.push("Unrecognized plain-text format (not EDIFACT, X12, XML, or JSON).".into());
        }
    }

    let auto_contrl = if parsed.doc_format == "EDIFACT" && errors.is_empty() {
        Some(generate_edifact_contrl(parsed))
    } else {
        None
    };

    let mut report = json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "warnings": warnings,
        "auto_contrl_preview": auto_contrl
    });
    report["parsed"] = document_preview(&document, "The checks above cover the full document.");
    report
}

fn diagnose_failure(err: &str) -> String {
    let low = err.to_lowercase();
    if low.contains("mic") {
        "MIC mismatch: the partner's signed receipt hashed different bytes than NORDGRID sent. Check compression order (compress-before-sign) or proxy body tampering.".into()
    } else if low.contains("cert") || low.contains("signature") || low.contains("cms") {
        "Certificate or signature failure: verify partner_cert_alias matches the partner's active certificate (check Certificate Vault expiry or set a fallback cert).".into()
    } else if low.contains("connection refused") || low.contains("timed out") {
        "Network unreachable: the partner's host/port did not accept the connection. Check endpoint URL, port (:10080/:2222/:6619), and firewall allowlist.".into()
    } else if low.contains("auth") || low.contains("password") || low.contains("key") {
        "Authentication rejected: check SFTP username/SSH public key or OFTP2 SSID/password.".into()
    } else {
        format!("Transfer failed with: {}. Inspect wire logs via `nordgrid_tail_logs` for exact stage details.", err)
    }
}

pub fn resolve_template(name: &str, doc_num: &str) -> Option<(String, String, String)> {
    match name.trim().to_lowercase().as_str() {
        "edifact_orders" | "orders" => Some((
            format!("{}_ORDERS.edi", doc_num),
            "application/EDIFACT".into(),
            sample_edifact_orders(doc_num),
        )),
        "edifact_desadv" | "desadv" => Some((
            format!("{}_DESADV.edi", doc_num),
            "application/EDIFACT".into(),
            sample_edifact_desadv(doc_num),
        )),
        "peppol_invoice" | "ubl" | "invoice" => Some((
            format!("{}_PEPPOL_INVOICE.xml", doc_num),
            "application/xml".into(),
            sample_peppol_invoice(doc_num),
        )),
        "x12_850" | "850" => Some((
            format!("{}_X12_850.edi", doc_num),
            "application/EDI-X12".into(),
            format!(
                "ISA*00*          *00*          *ZZ*NORDGRIDUS01   *ZZ*ACMERETAIL01   *261218*0955*U*00401*000000101*0*P*>~\nGS*PO*NORDGRIDUS01*ACMERETAIL01*20261218*0955*101*X*004010~\nST*850*0001~\nBEG*00*NE*{}**20261218~\nCUR*BY*USD~\nN1*BY*ACME RETAIL CORP*92*0012345~\nPO1*1*50*EA*19.95**UP*012345678905~\nCTT*1~\nSE*7*0001~\nGE*1*101~\nIEA*1*000000101~\n",
                doc_num
            ),
        )),
        "finvoice" | "finvoice_30" => Some((
            format!("{}_FINVOICE30.xml", doc_num),
            "application/xml".into(),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Finvoice Version="3.0">
  <MessageTransmissionDetails>
    <MessageSenderDetails><FromIdentifier>003712345678</FromIdentifier></MessageSenderDetails>
    <MessageReceiverDetails><ToIdentifier>003787654321</ToIdentifier></MessageReceiverDetails>
  </MessageTransmissionDetails>
  <SellerPartyDetails><SellerOrganisationName>NORDGRID OY</SellerOrganisationName></SellerPartyDetails>
  <BuyerPartyDetails><BuyerOrganisationName>HELSINKI RETAIL OYJ</BuyerOrganisationName></BuyerPartyDetails>
  <InvoiceDetails>
    <InvoiceTypeCode>INV01</InvoiceTypeCode>
    <InvoiceNumber>FIN-{}</InvoiceNumber>
    <InvoiceDate Format="CCYYMMDD">20261218</InvoiceDate>
    <InvoiceTotalVatIncludedAmount AmountCurrencyIdentifier="EUR">4960.00</InvoiceTotalVatIncludedAmount>
  </InvoiceDetails>
</Finvoice>"#,
                doc_num
            ),
        )),
        _ => None,
    }
}

fn read_resource(state: &AppState, uri: &str) -> Result<Value, (i32, String)> {
    let data = match uri {
        "nordgrid://guide/quickstart" => build_guide_payload(&state.db, state.mcp.call_count()),
        "nordgrid://status/overview" => tool_status(state).3,
        "nordgrid://partners/catalog" => tool_list_partners(state, &json!({})).3,
        "nordgrid://certificates/vault" => tool_certificates(state, &json!({"action": "list"})).3,
        _ => return Err((-32602, format!("Unknown resource URI '{}'", uri))),
    };
    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": serde_json::to_string_pretty(&data).unwrap_or_default()
        }]
    }))
}

fn get_prompt(name: &str, args: &Value) -> Result<Value, (i32, String)> {
    let text = match name {
        "onboard_trading_partner" => {
            let partner = args.get("partner_name").and_then(|v| v.as_str()).unwrap_or("<Partner Name>");
            let protocol = args.get("protocol").and_then(|v| v.as_str()).unwrap_or("AS2");
            format!(
                "Guide me step-by-step to onboard '{}' over {} on NORDGRID:\n1. Call `nordgrid_status` and `nordgrid_explain` (topic='{}').\n2. Check our certificates with `nordgrid_certificates` (action='list').\n3. Tell me clearly in plain English what information I need from '{}' and what we give them.\n4. Stage the connection with `nordgrid_setup_partner` using `dry_run: true` first so I can review before confirming.",
                partner, protocol, protocol.to_lowercase(), partner
            )
        }
        "diagnose_failed_transfer" => {
            let id = args.get("message_id").and_then(|v| v.as_str()).unwrap_or("latest failed message");
            format!(
                "Diagnose transfer '{}':\n1. Call `nordgrid_inspect_messages` to inspect its events, receipt status, and error.\n2. Call `nordgrid_tail_logs` for the matching protocol.\n3. Explain root cause in plain English and propose the safest fix.",
                id
            )
        }
        "rotate_expiring_certificates" => {
            "Check all certificates with `nordgrid_certificates` (action='list'), identify any expiring within 60 days, and walk me through zero-downtime dual-cert rotation using `partner_fallback_cert_alias`.".into()
        }
        "migrate_from_openas2" => {
            "Call `nordgrid_audit_openas2` (with apply=false first) to inspect legacy OpenAS2 partnerships, summarize every security defect (weak ciphers/unsigned MDN/etc.), and wait for my confirmation before importing.".into()
        }
        _ => return Err((-32602, format!("Unknown prompt '{}'", name))),
    };
    Ok(json!({
        "description": format!("NORDGRID workflow prompt: {}", name),
        "messages": [{ "role": "user", "content": { "type": "text", "text": text } }]
    }))
}

pub fn mcp_resources_catalog() -> Vec<Value> {
    vec![
        json!({ "uri": "nordgrid://guide/quickstart", "name": "Quickstart & Protocol Playbooks", "description": "Plain-English setup checklist, glossary, and AS2/SFTP/OFTP2 onboarding playbooks", "mimeType": "application/json" }),
        json!({ "uri": "nordgrid://status/overview", "name": "Live Gateway Status", "description": "Active listeners, KPI counts, partner IDs, and certificate expiry overview", "mimeType": "application/json" }),
        json!({ "uri": "nordgrid://partners/catalog", "name": "Trading Partner Catalog", "description": "All configured AS2, SFTP, and OFTP2 connections (secrets redacted)", "mimeType": "application/json" }),
        json!({ "uri": "nordgrid://certificates/vault", "name": "Certificate & SSH Key Vault", "description": "Public X.509 and SSH key inventory with expiry countdowns (private keys redacted)", "mimeType": "application/json" }),
    ]
}

pub fn mcp_prompts_catalog() -> Vec<Value> {
    vec![
        json!({
            "name": "onboard_trading_partner",
            "description": "Guided workflow to onboard a new AS2, SFTP, or OFTP2 trading partner.",
            "arguments": [
                { "name": "partner_name", "description": "Partner company name", "required": true },
                { "name": "protocol", "description": "AS2, SFTP, or OFTP2", "required": true }
            ]
        }),
        json!({
            "name": "diagnose_failed_transfer",
            "description": "Root-cause diagnosis of a failed EDI transfer using ledger events and wire logs.",
            "arguments": [{ "name": "message_id", "description": "Message UUID or RFC Message-ID", "required": false }]
        }),
        json!({
            "name": "rotate_expiring_certificates",
            "description": "Zero-downtime certificate expiry audit and dual-cert rotation guide.",
            "arguments": []
        }),
        json!({
            "name": "migrate_from_openas2",
            "description": "Audit legacy OpenAS2 XML for security flaws and safely convert partnerships.",
            "arguments": []
        }),
    ]
}

pub fn mcp_tool_schemas() -> Vec<Value> {
    vec![
        json!({
            "name": "nordgrid_status",
            "description": "CALL THIS FIRST. Returns live NORDGRID health, active listeners (AS2/SFTP/OFTP2/HTTP), message KPIs, exact partner IDs & names, certificate aliases & expiry, and the live Setup Readiness Checklist.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        }),
        json!({
            "name": "nordgrid_explain",
            "description": "Returns plain-English explanations & step-by-step setup playbooks for any NORDGRID or EDI topic so you never guess protocol terms.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": {
                        "type": "string",
                        "enum": ["overview", "as2", "sftp", "oftp2", "certificates", "mdn_eerp", "edi", "openas2_migration", "mcp_safety"],
                        "description": "Topic to explain in plain English"
                    }
                }
            }
        }),
        json!({
            "name": "nordgrid_list_partners",
            "description": "List all configured trading partner connections (secrets redacted), optionally filtered by protocol.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "protocol": { "type": "string", "enum": ["AS2", "SFTP", "OFTP2"] }
                }
            }
        }),
        json!({
            "name": "nordgrid_setup_partner",
            "description": "Safely create or update an AS2, SFTP, or OFTP2 partner connection. DEFAULTS TO dry_run=true! First call validates fields & cert aliases and returns a single-use confirm_token. Re-call with dry_run=false and that confirm_token to save.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["name", "protocol"],
                "properties": {
                    "id": { "type": "string", "description": "Optional existing connection ID to update" },
                    "name": { "type": "string", "description": "Human-readable trading partner name" },
                    "protocol": { "type": "string", "enum": ["AS2", "SFTP", "OFTP2"] },
                    "description": { "type": "string" },
                    "local_id": { "type": "string", "description": "Our AS2/OFTP2/partner ID" },
                    "remote_id": { "type": "string", "description": "Partner's AS2/OFTP2/partner ID" },
                    "endpoint_url": { "type": "string", "description": "AS2 HTTPS URL, sftp://, or oftp2://" },
                    "local_cert_alias": { "type": "string" },
                    "partner_cert_alias": { "type": "string" },
                    "partner_fallback_cert_alias": { "type": "string", "description": "Upcoming partner cert for zero-downtime rotation" },
                    "sftp_host": { "type": "string" },
                    "sftp_port": { "type": "integer" },
                    "sftp_username": { "type": "string" },
                    "sftp_public_key": { "type": "string" },
                    "sftp_require_pubkey": {
                        "type": "boolean",
                        "description": "SSH public key only, no password login. True for new partners unless you set it to false."
                    },
                    "sftp_allowed_ips": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Per-partner source IP/CIDR allowlist enforced live pre-auth (e.g. ['195.67.12.40/32', '127.0.0.1/32'])"
                    },
                    "oftp2_host": { "type": "string" },
                    "oftp2_port": { "type": "integer" },
                    "oftp2_local_ssid": { "type": "string" },
                    "oftp2_remote_ssid": { "type": "string" },
                    "oftp2_use_tls": { "type": "boolean", "description": "True for new partners unless you set it to false." },
                    "dry_run": { "type": "boolean", "default": true, "description": "Defaults to true (safe preview). Set false WITH confirm_token to save." },
                    "confirm_token": { "type": "string", "description": "Single-use ngc_... token returned by dry_run=true" }
                }
            }
        }),
        json!({
            "name": "nordgrid_get_exchange_sheet",
            "description": "Generates the copy-paste Partner Exchange Sheet ('give this to your customer/supplier') for any connection by ID or fuzzy partner name.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "connection_id": { "type": "string" },
                    "partner_name": { "type": "string", "description": "Fuzzy match on partner name or protocol (e.g. 'Fjordmart', 'SFTP')" }
                }
            }
        }),
        json!({
            "name": "nordgrid_validate_edi",
            "description": "Decodes EDIFACT, ANSI X12, Peppol UBL XML, Finvoice, or JSON BEFORE sending and checks that the envelope is complete or that the XML or JSON can be parsed. It does not check the document against a schema or a partner's rules. Returns segment table, errors, and auto-CONTRL preview.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "payload": { "type": "string", "description": "Raw EDI/XML/JSON payload to validate" },
                    "template": { "type": "string", "enum": ["edifact_orders", "edifact_desadv", "peppol_invoice", "x12_850", "finvoice"], "description": "Or test a built-in realistic template" },
                    "content_type": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "nordgrid_send_document",
            "description": "Sends an EDI document over AS2 1.2, SFTP, or OFTP2. DEFAULTS TO dry_run=true! Runs EDI preflight validation first, refuses broken payloads, and requires echoing back confirm_token with dry_run=false to actually transmit.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "connection_id": { "type": "string" },
                    "partner_name": { "type": "string", "description": "Partner name or protocol shortcut (e.g. 'Fjordmart', 'Nordic ERP')" },
                    "template": { "type": "string", "enum": ["edifact_orders", "edifact_desadv", "peppol_invoice", "x12_850", "finvoice"], "description": "Use a built-in valid EDI sample template" },
                    "payload": { "type": "string", "description": "Custom EDI/XML/JSON document (if not using template)" },
                    "filename": { "type": "string" },
                    "content_type": { "type": "string" },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "nordgrid_test_connection",
            "description": "Runs a live end-to-end wire test for a connection. Executes immediately for local loopback (127.0.0.1/localhost) connections; requires dry_run=false + confirm_token for external partners.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "connection_id": { "type": "string" },
                    "partner_name": { "type": "string" },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "nordgrid_inspect_messages",
            "description": "Search recent transfers OR inspect a single transfer by `id` (UUID or RFC Message-ID) including decoded EDI segments, signed MDN/EERP receipt, MIC hash, hash manifest, and plain-English failure diagnosis.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Specific message UUID or Message-ID for full forensic inspection" },
                    "protocol": { "type": "string", "enum": ["AS2", "SFTP", "OFTP2"] },
                    "direction": { "type": "string", "enum": ["INBOUND", "OUTBOUND"] },
                    "status": { "type": "string", "enum": ["DELIVERED", "RECEIVED", "FAILED", "DUPLICATE"] },
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 }
                }
            }
        }),
        json!({
            "name": "nordgrid_certificates",
            "description": "List, generate (RSA-2048/ECDSA P-256/SSH Ed25519), or import PUBLIC certificates/SSH keys. Private keys are NEVER accepted or returned over MCP. Generate/import default to dry_run=true.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "generate", "import"], "default": "list" },
                    "alias": { "type": "string" },
                    "algorithm": { "type": "string", "enum": ["rsa", "ecdsa", "ssh_ed25519"] },
                    "kind": { "type": "string", "enum": ["x509_local", "x509_partner", "ssh_partner"] },
                    "common_name": { "type": "string" },
                    "organization": { "type": "string" },
                    "validity_days": { "type": "integer", "default": 730 },
                    "pem_cert": { "type": "string", "description": "Public PEM certificate or SSH public key (for action='import')" },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "nordgrid_audit_openas2",
            "description": "XXE-safe OpenAS2 partnerships.xml security auditor and importer. Read-only audit by default (`apply: false`). Setting `apply: true` defaults to `dry_run: true` + confirm_token.",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "partnerships_xml": { "type": "string", "description": "Contents of partnerships.xml. Give this or config_dir." },
                    "config_dir": { "type": "string", "description": "Folder with partnerships.xml, relative to where the gateway runs" },
                    "apply": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true },
                    "confirm_token": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "nordgrid_tail_logs",
            "description": "Tail recent structured NORDGRID wire & MCP audit logs filtered by protocol (AS2/SFTP/OFTP2/MCP/CRYPTO/SYSTEM), level, or text query.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "protocol": { "type": "string", "enum": ["AS2", "SFTP", "OFTP2", "MCP", "CRYPTO", "SYSTEM"] },
                    "level": { "type": "string", "enum": ["INFO", "WARN", "ERROR"] },
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "default": 40 }
                }
            }
        }),
        json!({
            "name": "nordgrid_sandbox",
            "description": "Manage & run per-customer isolated test environments (Customer Sandbox <-> Virtual Counterparty with separate asymmetric keys, Corner 4 HMAC webhook sink, SFTP /outbound staging, Auto-CONTRL, duplicate replay tests, fault injection, reset & safe prod draft promotion).",
            "annotations": { "readOnlyHint": false, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "create", "inspect", "send", "simulate_inbound", "test_replay", "run_suite", "set_faults", "reset", "promote"],
                        "default": "list"
                    },
                    "slug": { "type": "string", "description": "Customer sandbox slug (e.g. 'acme-nordic')" },
                    "customer_name": { "type": "string", "description": "Customer display name for action='create'" },
                    "protocol": { "type": "string", "enum": ["AS2", "SFTP", "OFTP2"], "default": "AS2" },
                    "template": { "type": "string", "enum": ["orders", "desadv", "ubl", "x12"] },
                    "payload": { "type": "string", "description": "Optional custom EDI/XML payload" },
                    "webhook_url": { "type": "string", "description": "Optional Corner 4 webhook URL override" },
                    "auto_contrl": { "type": "boolean" },
                    "fault_profile": { "type": "object", "description": "Optional FaultProfile flags (as2_unsigned_mdn, as2_corrupt_mic, as2_http_500, as2_delay_ms, as2_use_fallback_cert, oftp2_corrupt_eerp, oftp2_reject_auth)" },
                    "dry_run": { "type": "boolean", "description": "true previews any action without doing it. Left out, reset and promote are previewed and the other actions run at once." },
                    "confirm_token": { "type": "string", "description": "Single-use confirmation token from dry_run preview (required for action='reset' and action='promote')" }
                }
            }
        }),
    ]
}

async fn tool_sandbox(state: &AppState, args: &Value) -> (bool, String, String, Value) {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("list");
    let slug = args.get("slug").and_then(|v| v.as_str()).unwrap_or("");

    let asked_for_preview = args.get("dry_run").and_then(|v| v.as_bool()) == Some(true);
    if asked_for_preview && matches!(action, "create" | "send" | "simulate_inbound" | "test_replay" | "run_suite" | "set_faults") {
        return (
            true,
            "DRY_RUN".into(),
            format!("Preview of sandbox action '{action}', nothing was done"),
            json!({
                "mode": "DRY_RUN_PREVIEW",
                "action": action,
                "slug": slug,
                "sandbox_exists": state.sandboxes.get(slug).is_some(),
                "to_execute": "Re-call `nordgrid_sandbox` with the same arguments and `dry_run: false`. This action stays inside the sandbox and needs no confirm_token."
            }),
        );
    }

    match action {
        "list" => {
            let list = state.sandboxes.list();
            (
                true,
                "READ".into(),
                format!("Listed {} customer sandbox(es)", list.len()),
                json!({ "count": list.len(), "sandboxes": list }),
            )
        }
        "create" => {
            let name = args.get("customer_name").and_then(|v| v.as_str()).unwrap_or("").trim();
            if name.is_empty() {
                return (false, "ERROR".into(), "Missing customer_name".into(), json!({"error": "Provide customer_name (e.g. 'Acme Nordic AB')"}));
            }
            let req = CreateSandboxReq {
                customer_name: name.into(),
                slug: if slug.is_empty() { None } else { Some(slug.into()) },
                webhook_url: args.get("webhook_url").and_then(|v| v.as_str()).map(|s| s.into()),
                auto_contrl: args.get("auto_contrl").and_then(|v| v.as_bool()),
            };
            match state.sandboxes.create(req).await {
                Ok(inst) => (
                    true,
                    "EXECUTED".into(),
                    format!("Provisioned sandbox '{}' for '{}'", inst.slug(), name),
                    inst.detail_json_without_secrets(),
                ),
                Err(e) => (false, "ERROR".into(), e.to_string(), json!({ "error": e.to_string() })),
            }
        }
        "inspect" => match state.sandboxes.get(slug) {
            Some(inst) => (true, "READ".into(), format!("Inspected sandbox '{}'", slug), inst.detail_json_without_secrets()),
            None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug), "available": state.sandboxes.list()})),
        },
        "send" => match state.sandboxes.get(slug) {
            Some(inst) => {
                let req = SandboxSendReq {
                    protocol: args.get("protocol").and_then(|v| v.as_str()).unwrap_or("AS2").into(),
                    template: args.get("template").and_then(|v| v.as_str()).map(|s| s.into()),
                    filename: args.get("filename").and_then(|v| v.as_str()).map(|s| s.into()),
                    content_type: None,
                    payload: args.get("payload").and_then(|v| v.as_str()).map(|s| s.into()),
                };
                match inst.send_from_customer(&req).await {
                    Ok(v) => (true, "EXECUTED".into(), format!("Sent {} in sandbox '{}'", req.protocol, slug), v),
                    Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
                }
            }
            None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug)})),
        },
        "simulate_inbound" => match state.sandboxes.get(slug) {
            Some(inst) => {
                let req = SandboxSendReq {
                    protocol: args.get("protocol").and_then(|v| v.as_str()).unwrap_or("AS2").into(),
                    template: args.get("template").and_then(|v| v.as_str()).map(|s| s.into()),
                    filename: args.get("filename").and_then(|v| v.as_str()).map(|s| s.into()),
                    content_type: None,
                    payload: args.get("payload").and_then(|v| v.as_str()).map(|s| s.into()),
                };
                match inst.simulate_partner_inbound(&req).await {
                    Ok(v) => (true, "EXECUTED".into(), format!("Simulated partner {} inbound into '{}'", req.protocol, slug), v),
                    Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
                }
            }
            None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug)})),
        },
        "test_replay" => match state.sandboxes.get(slug) {
            Some(inst) => match inst.test_duplicate_replay().await {
                Ok(v) => (true, "EXECUTED".into(), format!("Ran duplicate replay test in '{}'", slug), v),
                Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
            },
            None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug)})),
        },
        "run_suite" => match state.sandboxes.get(slug) {
            Some(inst) => match inst.run_e2e_suite().await {
                Ok(v) => (true, "EXECUTED".into(), format!("Ran full E2E suite in sandbox '{}'", slug), v),
                Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
            },
            None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug)})),
        },
        "set_faults" => {
            let fp: FaultProfile = args
                .get("fault_profile")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let req = UpdateSandboxConfigReq {
                webhook_url: args.get("webhook_url").and_then(|v| v.as_str()).map(|s| s.into()),
                auto_contrl: args.get("auto_contrl").and_then(|v| v.as_bool()),
                fault_profile: Some(fp),
            };
            match state.sandboxes.update_config(slug, req) {
                Ok(meta) => (true, "EXECUTED".into(), format!("Updated sandbox '{}' fault/config profile", slug), json!({ "slug": slug, "auto_contrl": meta.auto_contrl, "fault_profile": meta.fault_profile })),
                Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
            }
        }
        "reset" => {
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let token = args.get("confirm_token").and_then(|v| v.as_str());
            if dry_run || token.is_none() {
                let issued = state.mcp.issue_token("nordgrid_sandbox", args);
                return (
                    true,
                    "DRY_RUN".into(),
                    format!("Dry-run sandbox reset for '{}'", slug),
                    json!({
                        "mode": "DRY_RUN_PREVIEW",
                        "action": "reset",
                        "slug": slug,
                        "confirm_token": issued,
                        "to_execute": format!("Re-call `nordgrid_sandbox` with `action: \"reset\"`, `slug: \"{}\"`, `dry_run: false`, and `confirm_token: \"{}\"`.", slug, issued)
                    }),
                );
            }
            if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_sandbox", args) {
                return (false, "BLOCKED".into(), err.clone(), json!({"error": err}));
            }
            match state.sandboxes.get(slug) {
                Some(inst) => match inst.reset() {
                    Ok(()) => (true, "EXECUTED".into(), format!("Reset sandbox '{}'", slug), json!({"reset": true, "slug": slug})),
                    Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
                },
                None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug)})),
            }
        }
        "promote" => {
            let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let token = args.get("confirm_token").and_then(|v| v.as_str());
            if dry_run || token.is_none() {
                let issued = state.mcp.issue_token("nordgrid_sandbox", args);
                return (
                    true,
                    "DRY_RUN".into(),
                    format!("Dry-run sandbox promote-to-prod for '{}'", slug),
                    json!({
                        "mode": "DRY_RUN_PREVIEW",
                        "action": "promote",
                        "slug": slug,
                        "confirm_token": issued,
                        "to_execute": format!("Re-call `nordgrid_sandbox` with `action: \"promote\"`, `slug: \"{}\"`, `dry_run: false`, and `confirm_token: \"{}\"`.", slug, issued)
                    }),
                );
            }
            if let Err(err) = state.mcp.consume_token(token.unwrap(), "nordgrid_sandbox", args) {
                return (false, "BLOCKED".into(), err.clone(), json!({"error": err}));
            }
            match state.sandboxes.get(slug) {
                Some(inst) => {
                    let proto = args.get("protocol").and_then(|v| v.as_str());
                    match inst.promote_to_prod(&state.db, proto) {
                        Ok(v) => (true, "EXECUTED".into(), format!("Created disabled prod draft(s) from sandbox '{}'", slug), v),
                        Err(e) => (false, "ERROR".into(), e.to_string(), json!({"error": e.to_string()})),
                    }
                }
                None => (false, "ERROR".into(), format!("Sandbox '{}' not found", slug), json!({"error": format!("Sandbox '{}' not found", slug)})),
            }
        }
        other => (false, "ERROR".into(), format!("Unknown sandbox action '{}'", other), json!({"error": format!("Unknown action '{}'", other)})),
    }
}

pub fn mcp_tool_summary_list() -> Vec<Value> {
    vec![
        json!({ "name": "nordgrid_status", "category": "read", "requires_confirm": false, "summary": "Gateway health, live listeners, partner IDs, cert expiry & setup checklist", "example_args": {} }),
        json!({ "name": "nordgrid_explain", "category": "read", "requires_confirm": false, "summary": "Plain-English EDI & setup mentor (AS2, SFTP, OFTP2, certs, MDN, MCP safety)", "example_args": { "topic": "as2" } }),
        json!({ "name": "nordgrid_list_partners", "category": "read", "requires_confirm": false, "summary": "List configured trading partner connections (secrets redacted)", "example_args": {} }),
        json!({ "name": "nordgrid_get_exchange_sheet", "category": "read", "requires_confirm": false, "summary": "Export copy-paste partner onboarding sheet by ID or name", "example_args": { "partner_name": "Fjordmart" } }),
        json!({ "name": "nordgrid_validate_edi", "category": "read", "requires_confirm": false, "summary": "Preflight-validate & decode EDIFACT/X12/Peppol/Finvoice + auto-CONTRL", "example_args": { "template": "edifact_orders" } }),
        json!({ "name": "nordgrid_inspect_messages", "category": "read", "requires_confirm": false, "summary": "Search ledger or inspect one transfer with signed receipt & hash manifest", "example_args": { "limit": 5 } }),
        json!({ "name": "nordgrid_tail_logs", "category": "read", "requires_confirm": false, "summary": "Tail structured wire & MCP audit logs", "example_args": { "limit": 15 } }),
        json!({ "name": "nordgrid_test_connection", "category": "safe-test", "requires_confirm": false, "summary": "Instant wire test for localhost loopbacks (requires confirm_token for external)", "example_args": { "partner_name": "Fjordmart" } }),
        json!({ "name": "nordgrid_sandbox", "category": "safe-test", "requires_confirm": true, "summary": "Provision & run isolated per-customer send->receive sandboxes (reset & promote require dry_run=false + confirm_token)", "example_args": { "action": "list" } }),
        json!({ "name": "nordgrid_send_document", "category": "guarded-write", "requires_confirm": true, "summary": "Send EDI doc (dry_run=true default + EDI preflight + confirm_token)", "example_args": { "partner_name": "Fjordmart", "template": "edifact_orders", "dry_run": true } }),
        json!({ "name": "nordgrid_setup_partner", "category": "guarded-write", "requires_confirm": true, "summary": "Create/update partner with cert validation & strong defaults (dry_run=true default)", "example_args": { "name": "Fjordmart Test", "protocol": "AS2", "endpoint_url": "http://127.0.0.1:10080/as2", "dry_run": true } }),
        json!({ "name": "nordgrid_certificates", "category": "guarded-write", "requires_confirm": true, "summary": "List/generate/import public certs & SSH keys (zero private key exposure)", "example_args": { "action": "list" } }),
        json!({ "name": "nordgrid_audit_openas2", "category": "guarded-write", "requires_confirm": true, "summary": "XXE-safe OpenAS2 partnerships.xml security audit & hardened importer", "example_args": { "apply": false } }),
    ]
}

/// Builds the full `/api/mcp/info` payload consumed by the Dashboard AI/MCP Cockpit & prototypes.
pub fn build_mcp_info(state: &AppState) -> Value {
    let http_addr = state
        .listeners
        .iter()
        .find(|l| l.protocol.contains("HTTP"))
        .map(|l| l.bind_addr.clone())
        .unwrap_or_else(|| "127.0.0.1:8080".into());
    let http_endpoint = format!("http://{}/mcp", http_addr);
    let bin_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "nordgrid".into());

    let auth_enabled = state.auth.is_enabled();
    let claude_code_cli = if auth_enabled {
        format!(
            "claude mcp add --transport http --header \"Authorization: Bearer $NORDGRID_API_TOKEN\" nordgrid {}",
            http_endpoint
        )
    } else {
        format!("claude mcp add --transport http nordgrid {}", http_endpoint)
    };
    let cursor_mcp = if auth_enabled {
        json!({
            "mcpServers": {
                "nordgrid": {
                    "url": http_endpoint,
                    "headers": { "Authorization": "Bearer ${NORDGRID_API_TOKEN}" }
                }
            }
        })
    } else {
        json!({
            "mcpServers": {
                "nordgrid": {
                    "url": http_endpoint
                }
            }
        })
    };

    json!({
        "protocol_version": MCP_PROTOCOL_VERSION,
        "http_endpoint": http_endpoint,
        "stdio_command": format!("nordgrid mcp --server-url http://{}", http_addr),
        "binary_path": bin_path,
        "auth_required": auth_enabled,
        "guardrails": {
            "dry_run_by_default": true,
            "confirm_token_ttl_secs": CONFIRM_TOKEN_TTL_SECS,
            "private_keys_redacted": true,
            "edi_preflight_validation": true,
            "loopback_fast_test": true,
            "audit_logging_enabled": true,
            "bearer_auth_enabled": auth_enabled
        },
        "tools": mcp_tool_summary_list(),
        "resources": mcp_resources_catalog(),
        "prompts": mcp_prompts_catalog(),
        "client_configs": {
            "claude_desktop": json!({
                "mcpServers": {
                    "nordgrid": {
                        "command": bin_path,
                        "args": ["mcp", "--server-url", format!("http://{}", http_addr)]
                    }
                }
            }),
            "claude_code_cli": claude_code_cli,
            "cursor_mcp_json": cursor_mcp,
            "t3_code_stdio": json!({
                "name": "nordgrid",
                "transport": "stdio",
                "command": bin_path,
                "args": ["mcp", "--server-url", format!("http://{}", http_addr)]
            })
        },
        "recent_calls": state.mcp.recent_calls()
    })
}

/// Where `nordgrid mcp` runs the tools. A session never moves from one to the other, or an AI client
/// could act on this computer's data and believe that it is the server's.
pub enum McpTarget {
    Server { url: String, api_token: Option<String> },
    Local(AppState),
}

/// Runs MCP over stdio (`stdin`/`stdout` newline-delimited JSON-RPC 2.0) for Claude Desktop, Cursor, T3 Code, etc.
pub async fn run_stdio_mcp(target: McpTarget) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = tokio::io::stdout();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match &target {
            McpTarget::Server { url, api_token } => ask_server(&client, url, api_token.as_deref(), trimmed).await,
            McpTarget::Local(state) => match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                Ok(req) => handle_jsonrpc(state, req).await,
                Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": e.to_string() } })),
            },
        };

        if let Some(resp_val) = response {
            let out = serde_json::to_string(&resp_val)?;
            stdout.write_all(out.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Passes one request on to the server. If the server does not answer it, the client gets an error.
async fn ask_server(client: &reqwest::Client, url: &str, api_token: Option<&str>, request: &str) -> Option<Value> {
    let mut call = client
        .post(format!("{}/mcp", url.trim_end_matches('/')))
        .header("content-type", "application/json")
        .body(request.to_string());
    if let Some(token) = api_token.map(str::trim).filter(|t| !t.is_empty()) {
        call = call.bearer_auth(token);
    }
    let problem = match call.send().await {
        Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
            "the server refused the login (HTTP 401). Set --api-token or NORDGRID_API_TOKEN".to_string()
        }
        Ok(resp) if !resp.status().is_success() => format!("the server answered HTTP {}", resp.status().as_u16()),
        Ok(resp) => match resp.text().await {
            Ok(text) if text.trim().is_empty() => "the server's answer is empty".to_string(),
            Ok(text) => match serde_json::from_str(&text) {
                Ok(answer) => return Some(answer),
                Err(_) => "the server's answer is not JSON".to_string(),
            },
            Err(e) => format!("the server's answer was cut off: {}", e.without_url()),
        },
        Err(e) => format!("the server cannot be reached: {}", e.without_url()),
    };
    // A notification has no id and gets no answer.
    let id = match serde_json::from_str::<Value>(request) {
        Ok(request) => request.get("id")?.clone(),
        Err(_) => Value::Null,
    };
    let message = format!("NORDGRID: {problem}. It is unknown whether the request was carried out.");
    Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32001, "message": message } }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ManagementAuth;
    use crate::sandbox::SandboxManager;
    use nordgrid_as2::As2Engine;
    use nordgrid_core::db::Database;
    use nordgrid_core::logs::LogHub;
    use nordgrid_core::vault::WormVault;
    use nordgrid_oftp2::Oftp2Engine;
    use nordgrid_sftp::SftpEngine;
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::sync::watch;

    #[tokio::test]
    async fn only_a_large_document_is_shortened_and_says_so() {
        let edi = |lines: usize| format!("UNB+UNOC:3+A+B+261221:1945+1'UNH+1+ORDERS:D:96A:UN'{}MOA+86:7'UNT+3+1'UNZ+1+1'", "LIN+1++7:EN'\n".repeat(lines));

        let small = &preflight_validate_payload(&edi(80_000), "")["parsed"];
        assert!(small.get("shortened").is_none());
        assert_eq!(small["decoded_segments"].as_array().unwrap().len(), 80_005);

        let large_edi = edi(100_000);
        let report = preflight_validate_payload(&large_edi, "");
        let large = &report["parsed"];
        assert_eq!((&report["valid"], &large["line_count"], &large["total_amount"]), (&json!(true), &json!(100_000), &json!("7")));
        let (segments, text) = (large["decoded_segments"].as_array().unwrap(), large["formatted_text"].as_str().unwrap());
        assert!(segments.len() > 80_000 && segments.len() < 100_000 && text.len() <= PREVIEW_LIMIT);
        assert_eq!(large["shortened"]["decoded_segments_shown"], segments.len());
        assert_eq!(large["shortened"]["formatted_text_bytes_shown"], text.len());

        // Inspecting a stored large message also shortens parsed_preview and points to the full payload.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("nordgrid-mcp-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), dir.join("sftp")).unwrap());
        let conn = PartnerConnection::new_default("P".into(), Protocol::Sftp);
        db.upsert_connection(&conn).unwrap();
        sftp.ingest_inbound_file(&conn, "big.edi", large_edi.as_bytes()).unwrap();
        let rec = db.list_messages(&MessageFilter::default()).unwrap().pop().unwrap();
        let (_tx, rx) = watch::channel(false);
        let state = AppState {
            db: db.clone(),
            vault: vault.clone(),
            logs: logs.clone(),
            as2: Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap()),
            sftp,
            oftp2: Arc::new(Oftp2Engine::new(db, vault.clone(), logs.clone())),
            mcp: McpHub::new(),
            sandboxes: SandboxManager::new(&dir, "127.0.0.1:0", "127.0.0.1:0", logs, None).unwrap(),
            worker: None,
            listeners: vec![],
            data_dir: dir.clone(),
            started_at: Instant::now(),
            auth: ManagementAuth::disabled(),
            trust_proxy: false,
            public_base_url: None,
            shutdown_rx: rx,
        };

        let (ok, _, _, ans) = tool_inspect_messages(&state, &json!({ "id": rec.id })).await;
        assert!(ok);
        let preview = &ans["parsed_preview"];
        assert_eq!((&preview["line_count"], &preview["total_amount"]), (&json!(100_000), &json!("7")));
        assert!(preview["shortened"]["note"].as_str().unwrap().contains(&format!("/api/messages/{}/payload", rec.id)));
        assert!(preview["formatted_text"].as_str().unwrap().len() <= PREVIEW_LIMIT);

        std::fs::remove_file(vault.root().join(rec.vault_dir.as_deref().unwrap()).join("payload.bin")).unwrap();
        let (ok, _, _, missing) = tool_inspect_messages(&state, &json!({ "id": rec.id })).await;
        assert!(ok && missing["parsed_preview"].is_null());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_xml_is_refused() {
        let valid = |xml: &str| preflight_validate_payload(xml, "application/xml")["valid"] == true;
        for xml in [
            "<?xml version=\"1.0\"?>\n<!-- note -->\n<a b=\"1\"><c/>x &amp; &#229;<![CDATA[<]]></a>\n",
            "\u{feff}<a/>",
            &resolve_template("ubl", "1").unwrap().2,
            &resolve_template("finvoice", "1").unwrap().2,
        ] {
            assert!(valid(xml), "{xml}: {:?}", check_well_formed(xml));
        }
        for xml in [
            "<a><1b/></a>",
            "<a b=\"&nope;\"/>",
            "<a><b></a></b>",
            "<a><b></b>",
            "<a></a><b></b>",
            "<a></a>text>",
            "</a>",
            "<a b=1/>",
            "<a b=\"1\" b=\"2\"/>",
            "<a b=\"<\"/>",
            "<a>&nbsp;</a>",
            "<a/><?xml version=\"1.0\"?>",
            "<!-- only a comment -->",
        ] {
            assert!(!valid(xml) && !valid(&format!("\u{feff}{xml}")), "{xml}");
        }
    }

    #[tokio::test]
    async fn a_server_that_fails_gives_an_error_and_never_local_data() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new().route("/mcp", axum::routing::post(|| async { axum::http::StatusCode::SERVICE_UNAVAILABLE }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::new();
        let ask = |request: &'static str| ask_server(&client, &url, None, request);

        let answer = ask(r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#).await.unwrap();
        assert_eq!(answer["id"], 7);
        assert!(answer["error"]["message"].as_str().unwrap().contains("HTTP 503") && answer.get("result").is_none());
        assert!(ask(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await.is_none());

        server.abort();
        let _ = server.await;
        let answer = ask(r#"{"jsonrpc":"2.0","id":8,"method":"tools/list"}"#).await.unwrap();
        assert!(answer["error"]["message"].as_str().unwrap().contains("cannot be reached"));
    }

    #[test]
    fn an_ai_client_gets_no_secret_from_an_address() {
        let mut conn = PartnerConnection::new_default("P".into(), Protocol::As2);
        conn.webhook_url = Some("https://hooks.example.com/services/SECRET".into());
        conn.endpoint_url = "https://u:SECRET@as2.example.com/as2".into();
        conn.async_mdn_url = Some("https://as2.example.com/mdn?key=SECRET".into());
        let shown = redact_connection(conn.clone());
        assert!(!shown.to_string().contains("SECRET"), "{shown}");
        conn.endpoint_url = "https://as2.example.com/as2".into();
        assert_eq!(redact_connection(conn)["endpoint_url"], "https://as2.example.com/as2");
    }
}
