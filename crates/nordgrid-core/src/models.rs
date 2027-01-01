use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Protocol {
    As2,
    Sftp,
    Oftp2,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::As2 => "AS2",
            Protocol::Sftp => "SFTP",
            Protocol::Oftp2 => "OFTP2",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "SFTP" => Protocol::Sftp,
            "OFTP2" => Protocol::Oftp2,
            _ => Protocol::As2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Direction {
    Inbound,
    Outbound,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Inbound => "INBOUND",
            Direction::Outbound => "OUTBOUND",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "INBOUND" => Direction::Inbound,
            _ => Direction::Outbound,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MessageStatus {
    Received,
    Sent,
    Delivered,
    Failed,
    Duplicate,
    Pending,
}

impl MessageStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            MessageStatus::Received => "RECEIVED",
            MessageStatus::Sent => "SENT",
            MessageStatus::Delivered => "DELIVERED",
            MessageStatus::Failed => "FAILED",
            MessageStatus::Duplicate => "DUPLICATE",
            MessageStatus::Pending => "PENDING",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "RECEIVED" => MessageStatus::Received,
            "SENT" => MessageStatus::Sent,
            "DELIVERED" => MessageStatus::Delivered,
            "FAILED" => MessageStatus::Failed,
            "DUPLICATE" => MessageStatus::Duplicate,
            _ => MessageStatus::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateRecord {
    pub id: String,
    pub alias: String,
    /// x509_local | x509_partner | ssh_host | ssh_partner
    pub kind: String,
    pub pem_cert: String,
    /// Stored internally, omitted from public list serialization when redacted
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pem_key: Option<String>,
    pub has_private_key: bool,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub days_remaining: Option<i64>,
    pub created_at: DateTime<Utc>,
}

impl CertificateRecord {
    pub fn redacted(&self) -> Self {
        let mut c = self.clone();
        c.pem_key = None;
        c
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartnerConnection {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub enabled: bool,
    pub description: String,
    pub local_id: String,
    pub remote_id: String,
    pub endpoint_url: String,

    // AS2 Settings
    pub local_cert_alias: Option<String>,
    pub partner_cert_alias: Option<String>,
    pub partner_fallback_cert_alias: Option<String>,
    pub sign_alg: String,
    pub encrypt_alg: String,
    pub compress: bool,
    pub mdn_mode: String, // sync | async | none
    pub mdn_signed: bool,
    /// Our callback URL sent in outbound `Receipt-Delivery-Option` when `mdn_mode == "async"`.
    pub async_mdn_url: Option<String>,
    /// Allowlisted partner callback URL permitted in inbound `Receipt-Delivery-Option` (SSRF guard).
    #[serde(default)]
    pub partner_async_mdn_url: Option<String>,
    pub require_signed: bool,
    pub require_encrypted: bool,
    pub http_auth_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_auth_pass: Option<String>,
    /// Optional inbound HTTP Basic Auth username required from this AS2 partner.
    #[serde(default)]
    pub inbound_http_auth_user: Option<String>,
    /// Optional inbound HTTP Basic Auth password required from this AS2 partner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_http_auth_pass: Option<String>,
    /// Optional per-partner source IP / CIDR allowlist for inbound AS2 traffic.
    #[serde(default)]
    pub as2_allowed_ips: Vec<String>,

    // Corner-4 Production Inbound Delivery Settings (overrides gateway defaults when set)
    /// Optional HMAC-SHA256 signed webhook URL called when an inbound document is verified for this partner.
    #[serde(default)]
    pub webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret for `webhook_url` (`X-Nordgrid-Signature-256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
    /// When true, verified inbound files for this partner are also atomically staged to SFTP `/outbound`.
    #[serde(default)]
    pub stage_to_sftp_outbound: bool,
    /// Optional target `Protocol::Sftp` connection ID whose `/outbound` directory receives staged AS2/OFTP2 inbound files.
    #[serde(default)]
    pub sftp_outbound_connection_id: Option<String>,

    // SFTP Settings
    pub sftp_host: Option<String>,
    pub sftp_port: Option<u16>,
    pub sftp_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sftp_password: Option<String>,
    pub sftp_public_key: Option<String>,
    /// Optional alias of a pinned SSH host public key (`ssh_host` / `ssh_partner`) for outbound SFTP MITM protection.
    #[serde(default)]
    pub sftp_host_key_alias: Option<String>,
    pub sftp_inbound_dir: String,
    pub sftp_outbound_dir: String,
    /// Optional per-partner SFTP source IP / CIDR allowlist (e.g. ["195.67.12.40/32", "127.0.0.1/32"]).
    /// Empty means allow any source IP (still subject to the gateway-wide SFTP allowlist).
    #[serde(default)]
    pub sftp_allowed_ips: Vec<String>,
    /// When true, password auth is completely rejected for this partner (SSH public key only).
    #[serde(default)]
    pub sftp_require_pubkey: bool,

    // OFTP2 Settings
    pub oftp2_host: Option<String>,
    pub oftp2_port: Option<u16>,
    pub oftp2_local_ssid: Option<String>,
    pub oftp2_remote_ssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oftp2_password: Option<String>,
    pub oftp2_use_tls: bool,
    pub oftp2_sign_eerp: bool,

    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl PartnerConnection {
    pub fn new_default(name: String, protocol: Protocol) -> Self {
        let now = Utc::now();
        Self {
            id: uuid::Uuid::now_v7().to_string(),
            name,
            protocol,
            enabled: true,
            description: String::new(),
            local_id: "NORDGRID_LOCAL".into(),
            remote_id: "PARTNER_REMOTE".into(),
            endpoint_url: String::new(),
            local_cert_alias: if protocol == Protocol::Sftp { None } else { Some("nordgrid-local".into()) },
            partner_cert_alias: if protocol == Protocol::Sftp { None } else { Some("demo-partner".into()) },
            partner_fallback_cert_alias: None,
            sign_alg: "sha-256".into(),
            encrypt_alg: "aes256-cbc".into(),
            compress: true,
            mdn_mode: "sync".into(),
            mdn_signed: true,
            async_mdn_url: None,
            partner_async_mdn_url: None,
            require_signed: true,
            require_encrypted: true,
            http_auth_user: None,
            http_auth_pass: None,
            inbound_http_auth_user: None,
            inbound_http_auth_pass: None,
            as2_allowed_ips: Vec::new(),
            webhook_url: None,
            webhook_secret: None,
            stage_to_sftp_outbound: false,
            sftp_outbound_connection_id: None,
            sftp_host: None,
            sftp_port: Some(2222),
            sftp_username: None,
            sftp_password: None,
            sftp_public_key: None,
            sftp_host_key_alias: None,
            sftp_inbound_dir: "/inbound".into(),
            sftp_outbound_dir: "/outbound".into(),
            sftp_allowed_ips: Vec::new(),
            sftp_require_pubkey: true,
            oftp2_host: None,
            oftp2_port: Some(6619),
            oftp2_local_ssid: Some("O0013NORDGRID001".into()),
            oftp2_remote_ssid: Some("O0013PARTNER001".into()),
            oftp2_password: None,
            oftp2_use_tls: true,
            oftp2_sign_eerp: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Without passwords and secrets, to show to a person or an AI client.
    pub fn redacted(mut self) -> Self {
        self.http_auth_pass = None;
        self.inbound_http_auth_pass = None;
        self.sftp_password = None;
        self.oftp2_password = None;
        self.webhook_secret = None;
        self
    }
}

/// A webhook address for logs and the dashboard: only scheme, host and port. Many services put the secret in the path.
pub fn url_for_logs(url: &str) -> String {
    let Some((scheme, rest)) = url.trim().split_once("://") else { return "(hidden address)".into() };
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let host = rest[..end].rsplit('@').next().unwrap_or_default();
    format!("{scheme}://{host}{}", if rest.len() > end + 1 { "/…" } else { "" })
}

/// A partner's address for logs and AI clients. One with a login or parameters may hold a secret, so only its host is shown.
pub fn endpoint_for_logs(url: &str) -> String {
    if url.contains(['@', '?', '#']) { url_for_logs(url) } else { url.to_string() }
}

#[cfg(test)]
mod url_tests {
    #[test]
    fn logs_get_no_secret_from_a_webhook_address() {
        for (url, shown) in [
            ("https://hooks.example.com/services/T0/SECRET", "https://hooks.example.com/…"),
            ("https://erp.example.com:8443?token=SECRET", "https://erp.example.com:8443/…"),
            ("https://user:SECRET@erp.example.com/", "https://erp.example.com"),
            ("https://erp.example.com\\SECRET", "https://erp.example.com/…"),
            ("http://[::1]:80/a", "http://[::1]:80/…"),
            ("https://erp.example.com", "https://erp.example.com"),
            ("SECRET", "(hidden address)"),
        ] {
            assert_eq!(super::url_for_logs(url), shown);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: String,
    pub protocol: Protocol,
    pub direction: Direction,
    pub status: MessageStatus,
    pub connection_id: Option<String>,
    pub partner_name: String,
    pub message_id: String,
    pub sender_id: String,
    pub receiver_id: String,
    pub filename: String,
    pub content_type: String,
    pub payload_size: i64,
    pub payload_sha256: String,
    pub doc_format: String,
    pub doc_type: String,
    pub doc_number: String,
    pub control_ref: String,
    pub mic_computed: Option<String>,
    pub mic_received: Option<String>,
    pub cipher_used: Option<String>,
    pub digest_used: Option<String>,
    pub signed: bool,
    pub encrypted: bool,
    pub compressed: bool,
    pub receipt_type: Option<String>,
    pub receipt_status: Option<String>,
    pub vault_dir: Option<String>,
    pub error_message: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferEvent {
    pub id: String,
    pub message_uuid: String,
    pub stage: String,
    pub detail: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub protocol: String,
    pub target: String,
    pub message_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardStats {
    pub total_messages: i64,
    pub delivered_count: i64,
    pub failed_count: i64,
    pub duplicate_blocked_count: i64,
    pub by_protocol: BTreeMap<String, i64>,
    pub active_connections: i64,
    pub total_certificates: i64,
    pub expiring_certificates: i64,
    pub listeners: Vec<ListenerStatus>,
    pub platform: PlatformInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerStatus {
    pub protocol: String,
    pub bind_addr: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub data_dir: String,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MessageFilter {
    pub protocol: Option<String>,
    pub direction: Option<String>,
    pub status: Option<String>,
    pub query: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenAs2MigrationReport {
    pub imported_connections: Vec<PartnerConnection>,
    pub security_findings: Vec<MigrationFinding>,
    pub partners_found: usize,
    pub partnerships_found: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationFinding {
    pub severity: String,
    pub source: String,
    pub issue: String,
    /// True if the imported connection differs from the OpenAS2 settings because of this.
    pub changed_on_import: bool,
    /// What was changed, or what the user has to do.
    pub action: String,
}

/// Configurable fault-injection profile applied on a sandbox Virtual Counterparty
/// so customers can test negative security & error-handling flows end-to-end.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FaultProfile {
    /// AS2: Return an unsigned MDN even when a signed MDN was requested (verifies downgrade rejection).
    #[serde(default)]
    pub as2_unsigned_mdn: bool,
    /// AS2: Corrupt the Received-Content-MIC inside the MDN (verifies MIC mismatch rejection).
    #[serde(default)]
    pub as2_corrupt_mic: bool,
    /// AS2: Return HTTP 500 Internal Server Error before ingesting.
    #[serde(default)]
    pub as2_http_500: bool,
    /// AS2: Artificial delay in milliseconds before answering (capped at 5000ms).
    #[serde(default)]
    pub as2_delay_ms: u64,
    /// AS2: Sign the MDN with the partner's fallback cert alias (tests zero-downtime cert rotation).
    #[serde(default)]
    pub as2_use_fallback_cert: bool,
    /// OFTP2: Corrupt the SHA-256 digest inside the signed EERP receipt.
    #[serde(default)]
    pub oftp2_corrupt_eerp: bool,
    /// OFTP2: Reject the session with ESID F04 (invalid password).
    #[serde(default)]
    pub oftp2_reject_auth: bool,
}

/// Corner 4 downstream delivery audit record (Sandbox Inbox, Webhook POST, or SFTP /outbound staging).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub id: String,
    pub message_uuid: String,
    pub message_id: String,
    pub protocol: Protocol,
    pub filename: String,
    pub doc_type: String,
    pub doc_number: String,
    /// INBOX | WEBHOOK | SFTP_OUTBOUND | WEBHOOK_SINK
    pub channel: String,
    pub target: String,
    /// DELIVERED | FAILED
    pub status: String,
    pub http_status: Option<i64>,
    pub latency_ms: Option<i64>,
    pub hmac_verified: Option<bool>,
    pub headers: BTreeMap<String, String>,
    pub response_body: Option<String>,
    pub error_message: Option<String>,
    pub payload_preview: String,
    pub delivered_at: DateTime<Utc>,
}

/// Optional callback invoked after an inbound message is verified, persisted to WORM, and stored in DB.
pub type InboundHook = std::sync::Arc<dyn Fn(MessageRecord, Vec<u8>) + Send + Sync>;

/// Durable background job intent committed atomically in the SAME SQLite transaction as the inbound `messages` row.
#[derive(Debug, Clone)]
pub struct PendingJobSpec {
    pub kind: String,
    pub message_uuid: String,
    pub connection_id: Option<String>,
    pub target_url: Option<String>,
    pub payload_json: serde_json::Value,
    pub max_attempts: i64,
    pub delay_secs: i64,
}

/// How often a retry job tries to send a document before it gives up.
const SEND_ATTEMPTS: i64 = 12;

impl PendingJobSpec {
    /// The job that sends a failed outbound message again.
    pub fn retry_send(rec: &MessageRecord, conn: &PartnerConnection, delay_secs: i64) -> Self {
        Self {
            kind: "OUTBOUND_SEND".into(),
            message_uuid: rec.id.clone(),
            connection_id: Some(conn.id.clone()),
            target_url: Some(conn.endpoint_url.clone()),
            payload_json: serde_json::json!({
                "protocol": conn.protocol.as_str(),
                "filename": rec.filename,
                "content_type": rec.content_type,
                "message_id": rec.message_id,
                "vault_dir": rec.vault_dir,
                "sfid_date": rec.metadata.get("sfid_date").and_then(|v| v.as_str()),
                "sfid_time": rec.metadata.get("sfid_time").and_then(|v| v.as_str()),
            }),
            max_attempts: SEND_ATTEMPTS,
            delay_secs,
        }
    }
}

/// Gateway-wide Corner-4 delivery & operational alerting configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeliverySettings {
    /// Default Corner-4 webhook URL for verified inbound documents when a partner connection does not override it.
    #[serde(default)]
    pub default_webhook_url: Option<String>,
    /// Signing secret for `default_webhook_url` (`X-Nordgrid-Signature-256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_webhook_secret: Option<String>,
    /// When true, stage verified inbound documents to the partner's SFTP `/outbound` directory by default.
    #[serde(default)]
    pub default_stage_to_sftp_outbound: bool,
    /// Optional default `Protocol::Sftp` connection ID used for staging AS2/OFTP2 inbound files when a partner does not override `sftp_outbound_connection_id`.
    #[serde(default)]
    pub default_sftp_outbound_connection_id: Option<String>,
    /// Allow webhooks targeting RFC 1918 / private LAN IPs (e.g. internal ERP endpoints behind VPN/VPC).
    #[serde(default)]
    pub allow_private_webhooks: bool,
    /// Optional webhook URL for operational alerts (dead-lettered transfers, Async MDN timeouts, cert expiry, SFTP bans).
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret for `alert_webhook_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_webhook_secret: Option<String>,
    /// Publicly reachable HTTPS base URL (e.g. `https://as2.customer.example`) rendered in partner Exchange Sheets.
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// Seconds before an outbound `SENT / AWAITING_ASYNC_MDN` transfer is marked FAILED (`ASYNC_MDN_TIMEOUT`).
    #[serde(default = "default_async_mdn_timeout_secs")]
    pub async_mdn_timeout_secs: u64,
}

fn default_async_mdn_timeout_secs() -> u64 {
    1800
}

impl Default for DeliverySettings {
    fn default() -> Self {
        Self {
            default_webhook_url: None,
            default_webhook_secret: None,
            default_stage_to_sftp_outbound: false,
            default_sftp_outbound_connection_id: None,
            allow_private_webhooks: false,
            alert_webhook_url: None,
            alert_webhook_secret: None,
            public_base_url: None,
            async_mdn_timeout_secs: default_async_mdn_timeout_secs(),
        }
    }
}

impl DeliverySettings {
    pub fn redacted(&self) -> Self {
        let mut s = self.clone();
        s.default_webhook_secret = None;
        s.alert_webhook_secret = None;
        s
    }
}

/// Durable SQLite-backed background job for outbound retries, Async MDN delivery, and Corner-4 webhooks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundJob {
    pub id: String,
    /// OUTBOUND_SEND | ASYNC_MDN_DISPATCH | CORNER4_WEBHOOK
    pub kind: String,
    pub message_uuid: String,
    pub connection_id: Option<String>,
    pub target_url: Option<String>,
    pub payload_json: serde_json::Value,
    pub attempts: i64,
    pub max_attempts: i64,
    /// PENDING | RUNNING | SUCCEEDED | DEAD
    pub status: String,
    pub last_error: Option<String>,
    pub next_attempt_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
