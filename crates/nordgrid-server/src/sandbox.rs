use crate::api::{sample_edifact_desadv, sample_edifact_orders, sample_peppol_invoice};
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use nordgrid_as2::As2Engine;
use nordgrid_core::db::Database;
use nordgrid_core::edi::{generate_edifact_contrl, summarize};
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::{
    DeliveryRecord, Direction, FaultProfile, InboundHook, MessageFilter, MessageRecord,
    MessageStatus, PartnerConnection, Protocol, url_for_logs,
};
use nordgrid_core::secrets::SecretCipher;
use nordgrid_core::vault::WormVault;
use nordgrid_crypto::certs::{generate_ssh_ed25519, generate_x509_rsa};
use nordgrid_oftp2::Oftp2Engine;
use nordgrid_sftp::SftpEngine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

pub const SANDBOX_VAULT_TTL_DAYS: u32 = 14;
pub const SANDBOX_TOKEN_PREFIX: &str = "ng_test_";

/// Persistent metadata for one isolated customer/user test environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxMeta {
    pub slug: String,
    pub customer_name: String,
    pub api_token: String,
    pub webhook_url: String,
    pub webhook_secret: String,
    pub auto_contrl: bool,
    pub vault_ttl_days: u32,
    #[serde(default)]
    pub fault_profile: FaultProfile,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub promoted_at: Option<DateTime<Utc>>,
}

impl SandboxMeta {
    fn secrets(&mut self) -> [(&'static str, &mut String); 3] {
        [
            ("api_token", &mut self.api_token),
            ("webhook_url", &mut self.webhook_url),
            ("webhook_secret", &mut self.webhook_secret),
        ]
    }

    /// Reads `sandbox.json`. The second value says whether it still holds a plaintext secret that must be encrypted.
    fn load(path: &Path, cipher: Option<&SecretCipher>) -> Result<(Self, bool)> {
        let mut meta: Self = serde_json::from_slice(&fs::read(path)?)?;
        let slug = meta.slug.clone();
        let mut plaintext = false;
        for (name, value) in meta.secrets() {
            if !SecretCipher::is_encrypted(value) {
                plaintext |= cipher.is_some();
                continue;
            }
            let cipher = cipher.ok_or_else(|| anyhow!("it is encrypted, but NORDGRID_MASTER_KEY is not set"))?;
            *value = cipher.decrypt(&format!("sandbox:{name}:{slug}"), value)?;
        }
        Ok((meta, plaintext))
    }

    fn save(&self, path: &Path, cipher: Option<&SecretCipher>) -> Result<()> {
        let mut stored = self.clone();
        if let Some(cipher) = cipher {
            for (name, value) in stored.secrets() {
                *value = cipher.encrypt(&format!("sandbox:{name}:{}", self.slug), value)?;
            }
        }
        // A crash halfway must not leave a cut-off file.
        let new = path.with_extension("json.new");
        fs::write(&new, serde_json::to_vec_pretty(&stored)?)
            .and_then(|()| fs::rename(&new, path))
            .with_context(|| format!("write {}", path.display()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadinessCheck {
    pub id: String,
    pub title: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSummary {
    pub slug: String,
    pub customer_name: String,
    pub api_token_prefix: String,
    pub auto_contrl: bool,
    pub active_faults: Vec<String>,
    pub customer_messages: usize,
    pub partner_messages: usize,
    pub deliveries: usize,
    pub readiness_passed: usize,
    pub readiness_total: usize,
    pub customer_sftp_port: u16,
    pub partner_sftp_port: u16,
    pub customer_oftp2_port: u16,
    pub partner_oftp2_port: u16,
    pub created_at: DateTime<Utc>,
    pub promoted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateSandboxReq {
    pub customer_name: String,
    pub slug: Option<String>,
    pub webhook_url: Option<String>,
    pub auto_contrl: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateSandboxConfigReq {
    pub webhook_url: Option<String>,
    pub auto_contrl: Option<bool>,
    pub fault_profile: Option<FaultProfile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SandboxSendReq {
    pub protocol: String,
    pub template: Option<String>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub payload: Option<String>,
}

pub struct SandboxSide {
    pub db: Database,
    pub vault: WormVault,
    pub logs: LogHub,
    pub as2: Arc<As2Engine>,
    pub sftp: Arc<SftpEngine>,
    pub oftp2: Arc<Oftp2Engine>,
    pub sftp_port: u16,
    pub oftp2_port: u16,
}

pub struct SandboxInstance {
    pub meta: Arc<RwLock<SandboxMeta>>,
    pub root_dir: PathBuf,
    pub customer: SandboxSide,
    pub partner: SandboxSide,
    pub faults: Arc<RwLock<FaultProfile>>,
    pub http_client: reqwest::Client,
    pub http_base_url: String,
    pub as2_base_url: String,
    cipher: Option<SecretCipher>,
    task_handles: Mutex<Vec<tokio::task::AbortHandle>>,
}

/// How the newest messages and deliveries of a sandbox went.
struct RecentActivity {
    customer: Vec<(Protocol, Direction, MessageStatus)>,
    partner: Vec<(Protocol, Direction, MessageStatus)>,
    /// Channel and status.
    deliveries: Vec<(String, String)>,
}

impl RecentActivity {
    /// Computes live end-to-end go-live readiness checks for this customer sandbox.
    fn readiness_checks(&self) -> Vec<ReadinessCheck> {
        let sent = |p| self.customer.contains(&(p, Direction::Outbound, MessageStatus::Delivered));
        let partner_got = |p| self.partner.contains(&(p, Direction::Inbound, MessageStatus::Received));
        let as2_ok = sent(Protocol::As2) && partner_got(Protocol::As2);
        let sftp_ok = sent(Protocol::Sftp) && partner_got(Protocol::Sftp);
        let oftp2_ok = sent(Protocol::Oftp2) && partner_got(Protocol::Oftp2);

        let cust_inbound_ok = self
            .customer
            .iter()
            .any(|(_, d, s)| *d == Direction::Inbound && *s == MessageStatus::Received);
        let webhook_ok = self
            .deliveries
            .iter()
            .any(|(channel, status)| (channel == "WEBHOOK" || channel == "WEBHOOK_SINK") && status == "DELIVERED");
        let sftp_pickup_ok = self
            .deliveries
            .iter()
            .any(|(channel, status)| channel == "SFTP_OUTBOUND" && status == "DELIVERED");

        let replay_blocked = self
            .customer
            .iter()
            .chain(&self.partner)
            .any(|(_, _, s)| *s == MessageStatus::Duplicate);

        vec![
            ReadinessCheck {
                id: "as2_e2e".into(),
                title: "AS2 1.2 Send -> Signed MDN & MIC".into(),
                passed: as2_ok,
                detail: if as2_ok {
                    "Asymmetric CMS sign/encrypt + signed MDN & MIC verified across separate keys".into()
                } else {
                    "Run an AS2 Outbound test to verify signed MDN & MIC match".into()
                },
            },
            ReadinessCheck {
                id: "sftp_e2e".into(),
                title: "SFTP SSH-Key-Only Atomic Transfer".into(),
                passed: sftp_ok,
                detail: if sftp_ok {
                    "Ed25519 SSH-key-only auth + .tmp -> rename commit verified".into()
                } else {
                    "Run an SFTP Outbound test to verify SSH-key-only atomic transfer".into()
                },
            },
            ReadinessCheck {
                id: "oftp2_e2e".into(),
                title: "OFTP2 CMS + Signed EERP Receipt".into(),
                passed: oftp2_ok,
                detail: if oftp2_ok {
                    "RFC 5024 SSID/SFID/DATA + CMS decrypt + signed EERP verified".into()
                } else {
                    "Run an OFTP2 Outbound test to verify signed EERP".into()
                },
            },
            ReadinessCheck {
                id: "corner4_receive".into(),
                title: "Inbound Receive -> Corner 4 Delivery".into(),
                passed: cust_inbound_ok && (webhook_ok || sftp_pickup_ok),
                detail: if cust_inbound_ok && webhook_ok && sftp_pickup_ok {
                    "Inbound doc verified, HMAC webhook delivered (2xx), and staged to SFTP /outbound".into()
                } else if cust_inbound_ok {
                    "Inbound doc received by gateway; awaiting Corner 4 webhook/pickup delivery".into()
                } else {
                    "Trigger 'Simulate Partner Send' (or Auto-CONTRL) to test inbound -> Corner 4 receive".into()
                },
            },
            ReadinessCheck {
                id: "replay_guard".into(),
                title: "Duplicate Message-ID Replay Blocked".into(),
                passed: replay_blocked,
                detail: if replay_blocked {
                    "Atomic dedup blocked replay and returned cached signed MDN".into()
                } else {
                    "Run 'Test Duplicate Replay' to verify replay protection".into()
                },
            },
        ]
    }
}

impl SandboxInstance {
    pub fn slug(&self) -> String {
        self.meta.read().unwrap().slug.clone()
    }

    pub fn snapshot_meta(&self) -> SandboxMeta {
        self.meta.read().unwrap().clone()
    }

    pub fn save_meta(&self) -> Result<()> {
        // Held while writing, so that two changes at once cannot mix.
        let meta = self.meta.write().unwrap();
        meta.save(&self.root_dir.join("sandbox.json"), self.cipher.as_ref())
    }

    pub fn shutdown(&self) {
        if let Ok(mut handles) = self.task_handles.lock() {
            for h in handles.drain(..) {
                h.abort();
            }
        }
    }

    fn recent_activity(&self) -> RecentActivity {
        RecentActivity {
            customer: self.customer.db.recent_message_states(500).unwrap_or_default(),
            partner: self.partner.db.recent_message_states(500).unwrap_or_default(),
            deliveries: self.customer.db.recent_delivery_states(200).unwrap_or_default(),
        }
    }

    pub fn readiness_checks(&self) -> Vec<ReadinessCheck> {
        self.recent_activity().readiness_checks()
    }

    pub fn active_fault_labels(&self) -> Vec<String> {
        let f = self.faults.read().unwrap().clone();
        let mut out = Vec::new();
        if f.as2_unsigned_mdn { out.push("AS2 Unsigned MDN".into()); }
        if f.as2_corrupt_mic { out.push("AS2 Corrupt MIC".into()); }
        if f.as2_http_500 { out.push("AS2 HTTP 500".into()); }
        if f.as2_delay_ms > 0 { out.push(format!("AS2 Delay {}ms", f.as2_delay_ms)); }
        if f.as2_use_fallback_cert { out.push("AS2 Fallback Cert Rotation".into()); }
        if f.oftp2_corrupt_eerp { out.push("OFTP2 Corrupt EERP".into()); }
        if f.oftp2_reject_auth { out.push("OFTP2 Reject Auth (F04)".into()); }
        out
    }

    pub fn summary(&self) -> SandboxSummary {
        let meta = self.snapshot_meta();
        let activity = self.recent_activity();
        let checks = activity.readiness_checks();
        let passed = checks.iter().filter(|c| c.passed).count();
        let prefix = if meta.api_token.len() > 16 {
            format!("{}…", &meta.api_token[..16])
        } else {
            meta.api_token.clone()
        };
        SandboxSummary {
            slug: meta.slug,
            customer_name: meta.customer_name,
            api_token_prefix: prefix,
            auto_contrl: meta.auto_contrl,
            active_faults: self.active_fault_labels(),
            customer_messages: activity.customer.len(),
            partner_messages: activity.partner.len(),
            deliveries: activity.deliveries.len(),
            readiness_passed: passed,
            readiness_total: checks.len(),
            customer_sftp_port: self.customer.sftp_port,
            partner_sftp_port: self.partner.sftp_port,
            customer_oftp2_port: self.customer.oftp2_port,
            partner_oftp2_port: self.partner.oftp2_port,
            created_at: meta.created_at,
            promoted_at: meta.promoted_at,
        }
    }

    /// Full JSON view of one customer sandbox (used by GET /api/sandboxes/{slug}).
    pub fn detail_json(&self) -> Value {
        let meta = self.snapshot_meta();
        let checks = self.readiness_checks();
        let conns = |db: &Database| -> Vec<_> {
            db.list_connections().unwrap_or_default().into_iter().map(PartnerConnection::redacted).collect()
        };
        let (cust_conns, part_conns) = (conns(&self.customer.db), conns(&self.partner.db));
        let cust_certs: Vec<_> = self
            .customer
            .db
            .list_certificates()
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.redacted())
            .collect();
        let part_certs: Vec<_> = self
            .partner
            .db
            .list_certificates()
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.redacted())
            .collect();
        let cust_msgs = self
            .customer
            .db
            .list_messages(&MessageFilter { limit: Some(150), ..Default::default() })
            .unwrap_or_default();
        let part_msgs = self
            .partner
            .db
            .list_messages(&MessageFilter { limit: Some(150), ..Default::default() })
            .unwrap_or_default();
        let cust_deliveries = self.customer.db.list_deliveries(100).unwrap_or_default();
        let part_deliveries = self.partner.db.list_deliveries(100).unwrap_or_default();

        json!({
            "meta": meta,
            "endpoints": {
                "customer_as2_url": format!("{}/sandbox/{}/customer/as2", self.as2_base_url, meta.slug),
                "partner_as2_url": format!("{}/sandbox/{}/partner/as2", self.as2_base_url, meta.slug),
                "customer_sftp": format!("127.0.0.1:{}", self.customer.sftp_port),
                "partner_sftp": format!("127.0.0.1:{}", self.partner.sftp_port),
                "customer_oftp2": format!("127.0.0.1:{}", self.customer.oftp2_port),
                "partner_oftp2": format!("127.0.0.1:{}", self.partner.oftp2_port),
                "builtin_webhook_sink": format!("{}/api/sandboxes/{}/webhook-sink", self.http_base_url, meta.slug),
                "send_api_url": format!("{}/api/sandboxes/{}/send", self.http_base_url, meta.slug),
            },
            "readiness": {
                "passed": checks.iter().filter(|c| c.passed).count(),
                "total": checks.len(),
                "checks": checks,
            },
            "active_faults": self.active_fault_labels(),
            "customer": {
                "connections": cust_conns,
                "certificates": cust_certs,
                "messages": cust_msgs,
                "deliveries": cust_deliveries,
                "sftp_shield": self.customer.sftp.shield.snapshot(),
            },
            "partner": {
                "connections": part_conns,
                "certificates": part_certs,
                "messages": part_msgs,
                "deliveries": part_deliveries,
                "sftp_shield": self.partner.sftp.shield.snapshot(),
            },
            "exchange_sheet": self.exchange_sheet_json(),
        })
    }

    /// `detail_json` for AI clients. They run the sandbox through their own tool, so they need no token or secret.
    pub fn detail_json_without_secrets(&self) -> Value {
        let mut detail = self.detail_json();
        if let Some(detail) = detail.as_object_mut() {
            detail.remove("exchange_sheet");
            if let Some(meta) = detail.get_mut("meta").and_then(Value::as_object_mut) {
                meta.retain(|name, _| !matches!(name.as_str(), "api_token" | "webhook_secret"));
                meta.insert("webhook_url".into(), url_for_logs(&self.snapshot_meta().webhook_url).into());
            }
        }
        detail
    }

    pub fn exchange_sheet_json(&self) -> Value {
        let meta = self.snapshot_meta();
        let cust_conns = self.customer.db.list_connections().unwrap_or_default();
        let as2_c = cust_conns.iter().find(|c| c.protocol == Protocol::As2);
        let sftp_c = cust_conns.iter().find(|c| c.protocol == Protocol::Sftp);
        let oftp_c = cust_conns.iter().find(|c| c.protocol == Protocol::Oftp2);
        let cust_cert = self
            .customer
            .db
            .get_certificate_by_alias("customer-local")
            .ok()
            .flatten()
            .map(|c| c.pem_cert);
        let cust_ssh_host = self
            .customer
            .db
            .get_certificate_by_alias("nordgrid-sftp-host")
            .ok()
            .flatten()
            .map(|c| c.pem_cert);

        let curl_send = format!(
            "curl -X POST '{}/api/sandboxes/{}/send' \\\n  -H 'Authorization: Bearer {}' \\\n  -H 'Content-Type: application/json' \\\n  -d '{{\"protocol\":\"AS2\",\"template\":\"orders\"}}'",
            self.http_base_url, meta.slug, meta.api_token
        );

        json!({
            "environment": "TEST ONLY (SANDBOX)",
            "customer_name": meta.customer_name,
            "slug": meta.slug,
            "api_token": meta.api_token,
            "webhook_url": meta.webhook_url,
            "webhook_secret": meta.webhook_secret,
            "as2": {
                "customer_as2_id": as2_c.map(|c| c.local_id.clone()),
                "virtual_partner_as2_id": as2_c.map(|c| c.remote_id.clone()),
                "customer_inbound_url": format!("{}/sandbox/{}/customer/as2", self.as2_base_url, meta.slug),
                "virtual_partner_url": format!("{}/sandbox/{}/partner/as2", self.as2_base_url, meta.slug),
                "encryption": "aes256-cbc",
                "signing": "sha-256",
                "mdn": "sync (signed)",
                "customer_public_cert_pem": cust_cert,
            },
            "sftp": {
                "customer_sftp_host": "127.0.0.1",
                "customer_sftp_port": self.customer.sftp_port,
                "virtual_partner_sftp_port": self.partner.sftp_port,
                "username": sftp_c.and_then(|c| c.sftp_username.clone()),
                "auth_mode": "SSH Public Key ONLY (Ed25519)",
                "inbound_dir": "/inbound",
                "outbound_pickup_dir": "/outbound",
                "customer_sftp_host_key": cust_ssh_host,
            },
            "oftp2": {
                "customer_oftp2_port": self.customer.oftp2_port,
                "virtual_partner_oftp2_port": self.partner.oftp2_port,
                "customer_ssid": oftp_c.and_then(|c| c.oftp2_local_ssid.clone()),
                "virtual_partner_ssid": oftp_c.and_then(|c| c.oftp2_remote_ssid.clone()),
                "signed_eerp": true,
            },
            "curl_example": curl_send,
        })
    }

    /// Flow A: Customer Sandbox sends a real wire transfer to the Virtual Counterparty.
    pub async fn send_from_customer(&self, req: &SandboxSendReq) -> Result<Value> {
        let proto = Protocol::parse(&req.protocol);
        let conn = self
            .customer
            .db
            .list_connections()?
            .into_iter()
            .find(|c| c.protocol == proto)
            .ok_or_else(|| anyhow!("no {} connection configured in customer sandbox", proto.as_str()))?;

        let (fname, ct, payload) = resolve_payload(proto, req);
        let out_rec = match proto {
            Protocol::As2 => self.customer.as2.send_message(&conn, &fname, &ct, payload.as_bytes()).await?,
            Protocol::Sftp => self.customer.sftp.send_message(&conn, &fname, &ct, payload.as_bytes()).await?,
            Protocol::Oftp2 => self.customer.oftp2.send_message(&conn, &fname, &ct, payload.as_bytes()).await?,
        };

        // Brief yield so partner inbound DB write & optional auto-CONTRL can settle
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let partner_inbound = self
            .partner
            .db
            .list_messages(&MessageFilter {
                protocol: Some(proto.as_str().into()),
                direction: Some("INBOUND".into()),
                limit: Some(5),
                ..Default::default()
            })
            .unwrap_or_default()
            .into_iter()
            .find(|m| m.message_id == out_rec.message_id || m.payload_sha256 == out_rec.payload_sha256);

        Ok(json!({
            "flow": "CUSTOMER_TO_PARTNER",
            "protocol": proto.as_str(),
            "customer_outbound": out_rec,
            "partner_inbound": partner_inbound,
            "auto_contrl_enabled": self.snapshot_meta().auto_contrl,
            "active_faults": self.active_fault_labels(),
        }))
    }

    /// Flow B: Virtual Counterparty sends a real wire transfer to the Customer Sandbox -> Corner 4 delivery.
    pub async fn simulate_partner_inbound(&self, req: &SandboxSendReq) -> Result<Value> {
        let proto = Protocol::parse(&req.protocol);
        let conn = self
            .partner
            .db
            .list_connections()?
            .into_iter()
            .find(|c| c.protocol == proto)
            .ok_or_else(|| anyhow!("no {} connection configured on virtual partner", proto.as_str()))?;

        let (fname, ct, payload) = resolve_payload(proto, req);
        let partner_out = match proto {
            Protocol::As2 => self.partner.as2.send_message(&conn, &fname, &ct, payload.as_bytes()).await?,
            Protocol::Sftp => self.partner.sftp.send_message(&conn, &fname, &ct, payload.as_bytes()).await?,
            Protocol::Oftp2 => self.partner.oftp2.send_message(&conn, &fname, &ct, payload.as_bytes()).await?,
        };

        // Give Corner 4 webhook & SFTP outbound dispatcher a moment to complete
        tokio::time::sleep(std::time::Duration::from_millis(220)).await;
        let customer_in = self
            .customer
            .db
            .list_messages(&MessageFilter {
                protocol: Some(proto.as_str().into()),
                direction: Some("INBOUND".into()),
                limit: Some(5),
                ..Default::default()
            })
            .unwrap_or_default()
            .into_iter()
            .find(|m| m.message_id == partner_out.message_id || m.payload_sha256 == partner_out.payload_sha256);

        let deliveries: Vec<DeliveryRecord> = if let Some(ref cin) = customer_in {
            self.customer
                .db
                .list_deliveries(30)
                .unwrap_or_default()
                .into_iter()
                .filter(|d| d.message_uuid == cin.id)
                .collect()
        } else {
            Vec::new()
        };

        Ok(json!({
            "flow": "PARTNER_TO_CUSTOMER",
            "protocol": proto.as_str(),
            "partner_outbound": partner_out,
            "customer_inbound": customer_in,
            "corner4_deliveries": deliveries,
        }))
    }

    /// Sends the same AS2 Message-ID twice over the wire to prove atomic duplicate replay blocking.
    pub async fn test_duplicate_replay(&self) -> Result<Value> {
        let conn = self
            .customer
            .db
            .list_connections()?
            .into_iter()
            .find(|c| c.protocol == Protocol::As2)
            .ok_or_else(|| anyhow!("no AS2 connection in customer sandbox"))?;

        let doc_num = format!("DUP-{}", &Uuid::new_v4().to_string()[..6].to_uppercase());
        let fixed_msg_id = format!("<replay-test-{}@{}.sandbox.nordgrid>", doc_num, self.slug());
        let payload = sample_edifact_orders(&doc_num);

        let first = self
            .customer
            .as2
            .send_message_with_id(&conn, &format!("{}_ORDERS.edi", doc_num), "application/EDIFACT", payload.as_bytes(), Some(&fixed_msg_id))
            .await?;

        let second = self
            .customer
            .as2
            .send_message_with_id(&conn, &format!("{}_ORDERS.edi", doc_num), "application/EDIFACT", payload.as_bytes(), Some(&fixed_msg_id))
            .await?;

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let dup_blocked = self
            .partner
            .db
            .list_messages(&MessageFilter {
                protocol: Some("AS2".into()),
                status: Some("DUPLICATE".into()),
                limit: Some(10),
                ..Default::default()
            })
            .unwrap_or_default()
            .into_iter()
            .find(|m| m.message_id == fixed_msg_id);

        Ok(json!({
            "test": "DUPLICATE_MESSAGE_ID_REPLAY",
            "message_id": fixed_msg_id,
            "first_send_status": first.status,
            "second_send_status": second.status,
            "second_receipt_status": second.receipt_status,
            "duplicate_blocked_on_receiver": dup_blocked.is_some(),
            "duplicate_record": dup_blocked,
            "passed": first.status == MessageStatus::Delivered && second.status == MessageStatus::Delivered && dup_blocked.is_some(),
        }))
    }

    /// Runs the full 1-click E2E verification suite (AS2/SFTP/OFTP2 Outbound + Inbound + Corner 4 + Duplicate Replay).
    pub async fn run_e2e_suite(&self) -> Result<Value> {
        // RAII guard guarantees previous fault profile is restored even if a step errors early
        struct FaultRestoreGuard {
            faults: Arc<RwLock<FaultProfile>>,
            prev: FaultProfile,
        }
        impl Drop for FaultRestoreGuard {
            fn drop(&mut self) {
                *self.faults.write().unwrap_or_else(|e| e.into_inner()) = self.prev.clone();
            }
        }
        let prev_faults = self.faults.read().unwrap_or_else(|e| e.into_inner()).clone();
        *self.faults.write().unwrap_or_else(|e| e.into_inner()) = FaultProfile::default();
        let _fault_guard = FaultRestoreGuard {
            faults: self.faults.clone(),
            prev: prev_faults,
        };

        let mut steps = Vec::new();
        for (proto, tpl) in [("AS2", "orders"), ("SFTP", "ubl"), ("OFTP2", "desadv")] {
            let out_res = self
                .send_from_customer(&SandboxSendReq {
                    protocol: proto.into(),
                    template: Some(tpl.into()),
                    filename: None,
                    content_type: None,
                    payload: None,
                })
                .await?;
            let ok = out_res["customer_outbound"]["status"] == "DELIVERED"
                && !out_res["partner_inbound"].is_null();
            steps.push(json!({
                "step": format!("{} Outbound (Customer -> Partner)", proto),
                "passed": ok,
                "result": out_res,
            }));
        }

        let in_res = self
            .simulate_partner_inbound(&SandboxSendReq {
                protocol: "AS2".into(),
                template: Some("orders".into()),
                filename: None,
                content_type: None,
                payload: None,
            })
            .await?;
        let in_ok = in_res["partner_outbound"]["status"] == "DELIVERED"
            && !in_res["customer_inbound"].is_null()
            && in_res["corner4_deliveries"]
                .as_array()
                .map(|a| a.iter().any(|d| d["status"] == "DELIVERED"))
                .unwrap_or(false);
        steps.push(json!({
            "step": "AS2 Inbound (Partner -> Customer -> Corner 4 Webhook & SFTP Pickup)",
            "passed": in_ok,
            "result": in_res,
        }));

        let dup_res = self.test_duplicate_replay().await?;
        let dup_ok = dup_res["passed"].as_bool().unwrap_or(false);
        steps.push(json!({
            "step": "AS2 Duplicate Message-ID Replay Guard",
            "passed": dup_ok,
            "result": dup_res,
        }));

        // Restore any previously selected faults via RAII guard before waiting on async webhooks
        drop(_fault_guard);

        // Wait briefly for any async Auto-CONTRL / webhooks to settle
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let all_passed = steps.iter().all(|s| s["passed"].as_bool().unwrap_or(false));
        let checks = self.readiness_checks();

        Ok(json!({
            "slug": self.slug(),
            "all_passed": all_passed,
            "steps": steps,
            "readiness": {
                "passed": checks.iter().filter(|c| c.passed).count(),
                "total": checks.len(),
                "checks": checks,
            }
        }))
    }

    /// Resets all messages, dedup ledger, deliveries, vault capsules, SFTP staged files, and bans while keeping config & certs.
    pub fn reset(&self) -> Result<()> {
        self.customer.db.clear_runtime_data()?;
        self.partner.db.clear_runtime_data()?;
        self.customer.vault.clear_all()?;
        self.partner.vault.clear_all()?;
        self.customer.sftp.shield.clear_all();
        self.partner.sftp.shield.clear_all();
        // Clean SFTP inbound/outbound staging files
        for root in [&self.customer.sftp.storage_root, &self.partner.sftp.storage_root] {
            if let Ok(entries) = fs::read_dir(root) {
                for ent in entries.flatten() {
                    if ent.path().is_dir() {
                        for sub in ["inbound", "outbound"] {
                            let d = ent.path().join(sub);
                            if d.is_dir() {
                                if let Ok(files) = fs::read_dir(&d) {
                                    for f in files.flatten() {
                                        let _ = fs::remove_file(f.path());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        *self.faults.write().unwrap() = FaultProfile::default();
        {
            let mut m = self.meta.write().unwrap();
            m.fault_profile = FaultProfile::default();
            m.updated_at = Utc::now();
        }
        self.save_meta()?;
        self.customer
            .logs
            .info("SANDBOX", "nordgrid::sandbox", None, format!("Sandbox '{}' reset cleanly (messages, dedup, deliveries & test vault cleared)", self.slug()));
        Ok(())
    }

    /// Safe Promote to Production: copies protocol/cipher/security settings into main DB as disabled drafts
    /// while stripping ALL test certificates, test endpoints, simulator IDs, and test passwords!
    pub fn promote_to_prod(&self, prod_db: &Database, protocol_filter: Option<&str>) -> Result<Value> {
        let meta = self.snapshot_meta();
        let cust_conns = self.customer.db.list_connections()?;
        let mut promoted = Vec::new();
        let mut stripped_items = Vec::new();

        for c in cust_conns {
            if let Some(pf) = protocol_filter {
                if !pf.is_empty() && !c.protocol.as_str().eq_ignore_ascii_case(pf) {
                    continue;
                }
            }
            let now = Utc::now();
            let draft_name = format!("{} — {} (Promoted Draft)", meta.customer_name, c.protocol.as_str());
            let mut prod_conn = PartnerConnection::new_default(draft_name.clone(), c.protocol);
            prod_conn.enabled = false; // Always disabled until real prod certs & endpoints are loaded!
            prod_conn.description = format!(
                "Promoted from sandbox '{}' on {}. Supply production certificates, partner IDs, and endpoints before enabling.",
                meta.slug,
                now.format("%Y-%m-%d")
            );
            prod_conn.local_id = format!("{}_PROD", slug_to_id(&meta.slug));
            prod_conn.remote_id = "<SET_REAL_PARTNER_ID>".into();
            prod_conn.endpoint_url = String::new();
            // Copy hardened protocol & crypto profile
            prod_conn.sign_alg = c.sign_alg.clone();
            prod_conn.encrypt_alg = c.encrypt_alg.clone();
            prod_conn.compress = c.compress;
            prod_conn.mdn_mode = c.mdn_mode.clone();
            prod_conn.mdn_signed = c.mdn_signed;
            prod_conn.require_signed = c.require_signed;
            prod_conn.require_encrypted = c.require_encrypted;
            prod_conn.sftp_inbound_dir = c.sftp_inbound_dir.clone();
            prod_conn.sftp_outbound_dir = c.sftp_outbound_dir.clone();
            prod_conn.sftp_require_pubkey = c.sftp_require_pubkey;
            prod_conn.oftp2_use_tls = true; // Enforce TLS in prod
            prod_conn.oftp2_sign_eerp = c.oftp2_sign_eerp;
            // Explicitly strip ALL test-only certs, endpoints, passwords & simulator keys
            prod_conn.local_cert_alias = None;
            prod_conn.partner_cert_alias = None;
            prod_conn.partner_fallback_cert_alias = None;
            prod_conn.async_mdn_url = None;
            prod_conn.partner_async_mdn_url = None;
            prod_conn.http_auth_user = None;
            prod_conn.http_auth_pass = None;
            prod_conn.inbound_http_auth_user = None;
            prod_conn.inbound_http_auth_pass = None;
            prod_conn.as2_allowed_ips = Vec::new();
            prod_conn.webhook_url = None;
            prod_conn.webhook_secret = None;
            prod_conn.stage_to_sftp_outbound = false;
            prod_conn.sftp_host = None;
            prod_conn.sftp_port = Some(2222);
            prod_conn.sftp_username = None;
            prod_conn.sftp_password = None;
            prod_conn.sftp_public_key = None;
            prod_conn.sftp_allowed_ips = Vec::new();
            prod_conn.oftp2_host = None;
            prod_conn.oftp2_port = Some(6619);
            prod_conn.oftp2_local_ssid = None;
            prod_conn.oftp2_remote_ssid = None;
            prod_conn.oftp2_password = None;

            // Avoid unique name collisions if promoted more than once
            if prod_db.get_connection(&draft_name)?.is_some() {
                prod_conn.name = format!(
                    "{} — {} (Promoted {})",
                    meta.customer_name,
                    c.protocol.as_str(),
                    now.format("%H%M%S")
                );
            }
            prod_db.upsert_connection(&prod_conn)?;
            promoted.push(json!({
                "id": prod_conn.id,
                "name": prod_conn.name,
                "protocol": prod_conn.protocol.as_str(),
                "enabled": false,
            }));
            stripped_items.push(format!(
                "{}: stripped TEST ONLY certs, simulator endpoint '{}', and test credentials",
                c.protocol.as_str(),
                c.endpoint_url
            ));
        }

        {
            let mut m = self.meta.write().unwrap();
            m.promoted_at = Some(Utc::now());
            m.updated_at = Utc::now();
        }
        self.save_meta()?;

        Ok(json!({
            "promoted": true,
            "slug": meta.slug,
            "created_draft_connections": promoted,
            "security_guardrails_applied": stripped_items,
            "next_steps": [
                "Open Connections & Setup to inspect the new disabled production draft(s).",
                "Assign your production local certificate and import your real partner's public certificate / SSH key.",
                "Set the real partner HTTPS AS2 URL, SFTP IP allowlist, or OFTP2 host:6619, then enable."
            ]
        }))
    }

    pub fn verify_api_token(&self, token: &str) -> bool {
        let expected = self.meta.read().unwrap_or_else(|e| e.into_inner()).api_token.clone();
        !token.is_empty() && ct_eq_bytes(token.as_bytes(), expected.as_bytes())
    }

    pub fn handle_builtin_webhook_sink(
        &self,
        signature_header: Option<&str>,
        headers_map: BTreeMap<String, String>,
        body: &[u8],
    ) -> Value {
        let meta = self.snapshot_meta();
        let expected_sig = format!("sha256={}", hmac_sha256_hex(meta.webhook_secret.as_bytes(), body));
        let hmac_ok = signature_header
            .map(|h| ct_eq_bytes(h.trim().to_ascii_lowercase().as_bytes(), expected_sig.as_bytes()))
            .unwrap_or(false);

        let parsed: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
        let msg_uuid = parsed["message_uuid"].as_str().unwrap_or("unknown").to_string();
        let msg_id = parsed["message_id"].as_str().unwrap_or("unknown").to_string();
        let proto = Protocol::parse(parsed["protocol"].as_str().unwrap_or("AS2"));
        let filename = parsed["filename"].as_str().unwrap_or("webhook.edi").to_string();
        let doc_type = parsed["doc_type"].as_str().unwrap_or("DOC").to_string();
        let doc_number = parsed["doc_number"].as_str().unwrap_or("-").to_string();
        let preview = parsed["payload_preview"]
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| String::from_utf8_lossy(body).chars().take(240).collect());

        let rec = DeliveryRecord {
            id: Uuid::now_v7().to_string(),
            message_uuid: msg_uuid,
            message_id: msg_id.clone(),
            protocol: proto,
            filename,
            doc_type,
            doc_number,
            channel: "WEBHOOK_SINK".into(),
            target: format!("sink://{}/webhook-sink", meta.slug),
            status: if hmac_ok { "DELIVERED".into() } else { "FAILED".into() },
            http_status: Some(if hmac_ok { 200 } else { 401 }),
            latency_ms: Some(1),
            hmac_verified: Some(hmac_ok),
            headers: headers_map,
            response_body: Some(if hmac_ok {
                "Accepted by built-in Corner 4 Webhook Sink (HMAC-SHA256 verified)".into()
            } else {
                "HMAC-SHA256 signature verification failed".into()
            }),
            error_message: if hmac_ok { None } else { Some("HMAC signature mismatch".into()) },
            payload_preview: preview,
            delivered_at: Utc::now(),
        };
        let _ = self.customer.db.insert_delivery(&rec);
        self.customer.logs.info(
            "WEBHOOK",
            "nordgrid::sandbox::webhook_sink",
            Some(&msg_id),
            format!("Built-in Corner 4 Webhook Sink received delivery (hmac_verified={})", hmac_ok),
        );

        json!({
            "accepted": hmac_ok,
            "hmac_verified": hmac_ok,
            "delivery_id": rec.id,
            "sandbox": meta.slug,
        })
    }
}

#[derive(Clone)]
pub struct SandboxManager {
    pub root_dir: PathBuf,
    pub http_base_url: String,
    pub as2_base_url: String,
    pub main_logs: LogHub,
    cipher: Option<SecretCipher>,
    pub sandboxes: Arc<RwLock<BTreeMap<String, Arc<SandboxInstance>>>>,
    not_loaded: Arc<RwLock<Vec<String>>>,
}

/// Starting a sandbox makes what is missing, so after an incomplete restore it would look healthy but be empty.
fn check_complete(dir: &Path) -> Result<()> {
    for file in ["sandbox.json", "customer/nordgrid.sqlite", "partner/nordgrid.sqlite"] {
        if !dir.join(file).exists() {
            bail!("{file} is missing");
        }
    }
    Ok(())
}

/// Checks that every saved sandbox can be read with this key, without starting it.
pub fn verify_files(data_dir: &Path, cipher: Option<&SecretCipher>) -> Result<usize> {
    let root = data_dir.join("sandboxes");
    let mut checked = 0;
    for entry in root.exists().then(|| fs::read_dir(&root)).transpose()?.into_iter().flatten() {
        let dir = entry?.path();
        if !dir.is_dir() {
            continue;
        }
        (|| -> Result<()> {
            check_complete(&dir)?;
            SandboxMeta::load(&dir.join("sandbox.json"), cipher)?;
            for side in ["customer", "partner"] {
                let path = dir.join(side).join("nordgrid.sqlite");
                nordgrid_core::fleet_db::integrity_check(&path)?;
                let db = Database::open_with_cipher(&path, cipher.cloned())?;
                db.list_certificates()?;
                db.list_connections()?;
            }
            Ok(())
        })()
        .map_err(|e| e.context(format!("sandbox in {}", dir.display())))?;
        checked += 1;
    }
    Ok(checked)
}

impl SandboxManager {
    pub fn new(
        data_dir: &Path,
        http_addr: &str,
        as2_addr: &str,
        main_logs: LogHub,
        cipher: Option<SecretCipher>,
    ) -> Result<Self> {
        let root_dir = data_dir.join("sandboxes");
        fs::create_dir_all(&root_dir)?;
        let http_base_url = normalize_http_base(http_addr);
        let as2_base_url = normalize_http_base(as2_addr);
        Ok(Self {
            root_dir,
            http_base_url,
            as2_base_url,
            main_logs,
            cipher,
            sandboxes: Arc::new(RwLock::new(BTreeMap::new())),
            not_loaded: Arc::default(),
        })
    }

    /// Claims the sandboxes of this data folder until the returned file is closed. Fails while another process has them.
    /// Loading a sandbox gives it new ports, so only one process may run them.
    pub fn claim(&self) -> Result<fs::File> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root_dir.join("in-use.lock"))?;
        file.try_lock()?;
        Ok(file)
    }

    /// Loads any existing customer sandboxes persisted under `<data_dir>/sandboxes/`.
    pub async fn load_existing(&self) -> Result<usize> {
        let mut loaded = 0;
        if let Ok(entries) = fs::read_dir(&self.root_dir) {
            for ent in entries.flatten() {
                let path = ent.path();
                let meta_path = path.join("sandbox.json");
                if path.is_dir() {
                    match self.load_one(&meta_path, path.clone()).await {
                        Ok(inst) => {
                            self.sandboxes.write().unwrap().insert(inst.slug(), inst);
                            loaded += 1;
                        }
                        Err(e) => {
                            self.main_logs.error(
                                "SANDBOX",
                                "nordgrid::sandbox",
                                None,
                                format!("The sandbox in {} could not be loaded: {e:#}", path.display()),
                            );
                            self.not_loaded.write().unwrap().push(ent.file_name().to_string_lossy().into_owned());
                        }
                    }
                }
            }
        }
        if loaded > 0 {
            self.main_logs.info(
                "SANDBOX",
                "nordgrid::sandbox",
                None,
                format!("Restored {} isolated customer sandbox environment(s)", loaded),
            );
        }
        Ok(loaded)
    }

    async fn load_one(&self, meta_path: &Path, dir: PathBuf) -> Result<Arc<SandboxInstance>> {
        check_complete(&dir)?;
        let (meta, plaintext) = SandboxMeta::load(meta_path, self.cipher.as_ref())?;
        let inst = self.boot_instance(meta, dir).await?;
        if plaintext {
            inst.save_meta()?;
        }
        Ok(inst)
    }

    pub fn finish_secret_cleanup(&self) {
        let all: Vec<_> = self.sandboxes.read().unwrap().values().cloned().collect();
        for s in all {
            s.customer.db.finish_secret_cleanup();
            s.partner.db.finish_secret_cleanup();
        }
    }

    pub fn problems(&self) -> Vec<String> {
        let broken = self.not_loaded.read().unwrap();
        let broken = broken.iter().map(|name| format!("The sandbox '{name}' could not be loaded. Live Logs says why."));
        let loaded = self.sandboxes.read().unwrap();
        let unclean = loaded.values().filter(|s| s.customer.db.secret_cleanup_pending() || s.partner.db.secret_cleanup_pending());
        let unclean = unclean.map(|s| format!("Old unencrypted copies of secrets remain in the sandbox '{}'. Nordgrid tries again every 10 minutes.", s.slug()));
        broken.chain(unclean).collect()
    }

    /// Deletes test documents older than the limit that each sandbox shows.
    pub fn expire(&self) {
        let all: Vec<_> = self.sandboxes.read().unwrap().values().cloned().collect();
        for s in all {
            let days = s.meta.read().unwrap().vault_ttl_days;
            let cutoff = Utc::now() - chrono::Duration::days(days.into());
            for side in [&s.customer, &s.partner] {
                let res = (|| -> Result<()> {
                    side.vault.expire(cutoff)?;
                    side.db.clear_previews(cutoff)?;
                    for (path, written) in crate::documents::sftp_files(&side.sftp.storage_root)? {
                        if written < std::time::SystemTime::from(cutoff) {
                            fs::remove_file(path)?;
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = res {
                    self.main_logs.error("SANDBOX", "nordgrid::sandbox", None, format!("Old test documents in sandbox '{}' could not be deleted: {e:#}", s.slug()));
                }
            }
        }
    }

    pub fn list(&self) -> Vec<SandboxSummary> {
        self.sandboxes
            .read()
            .unwrap()
            .values()
            .map(|s| s.summary())
            .collect()
    }

    pub fn get(&self, slug: &str) -> Option<Arc<SandboxInstance>> {
        self.sandboxes.read().unwrap().get(slug).cloned()
    }

    pub async fn create(&self, req: CreateSandboxReq) -> Result<Arc<SandboxInstance>> {
        let name = req.customer_name.trim().to_string();
        if name.is_empty() {
            bail!("customer_name must not be empty");
        }
        let raw_slug = req
            .slug
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&name);
        let slug = sanitize_slug(raw_slug);
        if slug.is_empty() {
            bail!("invalid sandbox slug");
        }
        if self.sandboxes.read().unwrap().contains_key(&slug)
            || self.root_dir.join(&slug).join("sandbox.json").exists()
        {
            bail!("sandbox '{}' already exists", slug);
        }

        let now = Utc::now();
        let api_token = format!("{SANDBOX_TOKEN_PREFIX}{}", &Uuid::new_v4().simple().to_string()[..24]);
        let webhook_secret = format!("whsec_test_{}", &Uuid::new_v4().simple().to_string()[..24]);
        let webhook_url = match req.webhook_url.filter(|u| !u.trim().is_empty()) {
            Some(u) => {
                validate_sandbox_webhook_url(&u, &self.http_base_url, &slug)?;
                u.trim().to_string()
            }
            None => format!("{}/api/sandboxes/{}/webhook-sink", self.http_base_url, slug),
        };

        let meta = SandboxMeta {
            slug: slug.clone(),
            customer_name: name.clone(),
            api_token,
            webhook_url,
            webhook_secret,
            auto_contrl: req.auto_contrl.unwrap_or(true),
            vault_ttl_days: SANDBOX_VAULT_TTL_DAYS,
            fault_profile: FaultProfile::default(),
            created_at: now,
            updated_at: now,
            promoted_at: None,
        };

        let sbx_dir = self.root_dir.join(&slug);
        fs::create_dir_all(&sbx_dir)?;
        meta.save(&sbx_dir.join("sandbox.json"), self.cipher.as_ref())?;

        let inst = self.boot_instance(meta, sbx_dir).await?;
        self.sandboxes.write().unwrap().insert(slug.clone(), inst.clone());
        self.main_logs.info(
            "SANDBOX",
            "nordgrid::sandbox",
            None,
            format!(
                "Provisioned isolated sandbox '{}' for '{}' (SFTP cust:{} partner:{}, OFTP2 cust:{} partner:{})",
                slug,
                name,
                inst.customer.sftp_port,
                inst.partner.sftp_port,
                inst.customer.oftp2_port,
                inst.partner.oftp2_port
            ),
        );
        Ok(inst)
    }

    pub fn update_config(&self, slug: &str, req: UpdateSandboxConfigReq) -> Result<SandboxMeta> {
        let inst = self
            .get(slug)
            .ok_or_else(|| anyhow!("sandbox '{}' not found", slug))?;
        if let Some(ref url) = req.webhook_url {
            let trimmed = url.trim();
            if !trimmed.is_empty() {
                validate_sandbox_webhook_url(trimmed, &self.http_base_url, slug)?;
            }
        }
        {
            let mut m = inst.meta.write().unwrap_or_else(|e| e.into_inner());
            if let Some(url) = req.webhook_url {
                m.webhook_url = url.trim().to_string();
            }
            if let Some(ac) = req.auto_contrl {
                m.auto_contrl = ac;
            }
            if let Some(fp) = req.fault_profile {
                *inst.faults.write().unwrap_or_else(|e| e.into_inner()) = fp.clone();
                m.fault_profile = fp;
            }
            m.updated_at = Utc::now();
        }
        inst.save_meta()?;
        Ok(inst.snapshot_meta())
    }

    pub fn shutdown_all(&self) {
        if let Ok(map) = self.sandboxes.read() {
            for inst in map.values() {
                inst.shutdown();
            }
        }
    }

    pub fn delete(&self, slug: &str) -> Result<bool> {
        let removed = self.sandboxes.write().unwrap().remove(slug);
        let Some(inst) = removed else {
            return Ok(false);
        };
        inst.shutdown();
        let _ = fs::remove_dir_all(&inst.root_dir);
        self.main_logs.warn(
            "SANDBOX",
            "nordgrid::sandbox",
            None,
            format!("Deleted customer sandbox '{}' and stopped its isolated listeners", slug),
        );
        Ok(true)
    }

    /// Boots both isolated nodes (`customer` and `partner`) for a sandbox with strict asymmetric keys,
    /// ephemeral TCP listeners, and Corner 4 + Auto-CONTRL dispatchers.
    async fn boot_instance(&self, meta: SandboxMeta, root_dir: PathBuf) -> Result<Arc<SandboxInstance>> {
        let cust_dir = root_dir.join("customer");
        let part_dir = root_dir.join("partner");
        fs::create_dir_all(&cust_dir)?;
        fs::create_dir_all(&part_dir)?;

        let open = |dir: &Path| Database::open_with_cipher(&dir.join("nordgrid.sqlite"), self.cipher.clone()).map(Database::without_readers);
        let (cust_db, part_db) = (open(&cust_dir)?, open(&part_dir)?);
        cust_db.verify_and_migrate_secrets()?;
        part_db.verify_and_migrate_secrets()?;
        let cust_vault = WormVault::new_sandbox(cust_dir.join("vault"), meta.vault_ttl_days)?;
        let part_vault = WormVault::new_sandbox(part_dir.join("vault"), meta.vault_ttl_days)?;
        let cust_logs = LogHub::new(cust_dir.join("logs"))?;
        let part_logs = LogHub::new(part_dir.join("logs"))?;

        // Bind dedicated isolated TCP listeners on ephemeral loopback ports (zero port collisions!)
        let cust_sftp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let cust_sftp_port = cust_sftp_listener.local_addr()?.port();
        let part_sftp_listener = TcpListener::bind("127.0.0.1:0").await?;
        let part_sftp_port = part_sftp_listener.local_addr()?.port();

        let cust_oftp2_listener = TcpListener::bind("127.0.0.1:0").await?;
        let cust_oftp2_port = cust_oftp2_listener.local_addr()?.port();
        let part_oftp2_listener = TcpListener::bind("127.0.0.1:0").await?;
        let part_oftp2_port = part_oftp2_listener.local_addr()?.port();

        // Seed strictly asymmetric keypairs (NEVER share private keys between customer and partner!)
        seed_asymmetric_certs(&cust_db, &part_db, &meta)?;
        seed_mirrored_connections(
            &cust_db,
            &part_db,
            &meta,
            &self.as2_base_url,
            cust_sftp_port,
            part_sftp_port,
            cust_oftp2_port,
            part_oftp2_port,
        )?;

        let faults = Arc::new(RwLock::new(meta.fault_profile.clone()));
        let (cust_in_tx, cust_in_rx) = mpsc::channel::<(MessageRecord, Vec<u8>)>(64);
        let (part_in_tx, part_in_rx) = mpsc::channel::<(MessageRecord, Vec<u8>)>(64);

        let cust_hook: InboundHook = Arc::new(move |rec, payload| {
            let _ = cust_in_tx.try_send((rec, payload));
        });
        let part_hook: InboundHook = Arc::new(move |rec, payload| {
            let _ = part_in_tx.try_send((rec, payload));
        });

        let cust_as2 = Arc::new(
            As2Engine::new(cust_db.clone(), cust_vault.clone(), cust_logs.clone())?
                .with_strict_asymmetric(true)
                .with_inbound_hook(cust_hook.clone()),
        );
        let cust_sftp = Arc::new(
            SftpEngine::new(cust_db.clone(), cust_vault.clone(), cust_logs.clone(), cust_dir.join("sftp"))?
                .with_inbound_hook(cust_hook.clone()),
        );
        let cust_oftp2 = Arc::new(
            Oftp2Engine::new(cust_db.clone(), cust_vault.clone(), cust_logs.clone())
                .with_strict_asymmetric(true)
                .with_inbound_hook(cust_hook),
        );

        let part_as2 = Arc::new(
            As2Engine::new(part_db.clone(), part_vault.clone(), part_logs.clone())?
                .with_strict_asymmetric(true)
                .with_faults(faults.clone())
                .with_fallback_sign_alias("virtual-partner-fallback")
                .with_inbound_hook(part_hook.clone()),
        );
        let part_sftp = Arc::new(
            SftpEngine::new(part_db.clone(), part_vault.clone(), part_logs.clone(), part_dir.join("sftp"))?
                .with_inbound_hook(part_hook.clone()),
        );
        let part_oftp2 = Arc::new(
            Oftp2Engine::new(part_db.clone(), part_vault.clone(), part_logs.clone())
                .with_strict_asymmetric(true)
                .with_faults(faults.clone())
                .with_inbound_hook(part_hook),
        );

        let http_client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let mut handles = Vec::new();
        {
            let srv = cust_sftp.clone();
            handles.push(tokio::spawn(async move {
                let _ = srv.start_server_bound(cust_sftp_listener).await;
            }).abort_handle());
        }
        {
            let srv = part_sftp.clone();
            handles.push(tokio::spawn(async move {
                let _ = srv.start_server_bound(part_sftp_listener).await;
            }).abort_handle());
        }
        {
            let srv = cust_oftp2.clone();
            handles.push(tokio::spawn(async move {
                let _ = srv.start_server_bound(cust_oftp2_listener).await;
            }).abort_handle());
        }
        {
            let srv = part_oftp2.clone();
            handles.push(tokio::spawn(async move {
                let _ = srv.start_server_bound(part_oftp2_listener).await;
            }).abort_handle());
        }

        let inst = Arc::new(SandboxInstance {
            meta: Arc::new(RwLock::new(meta)),
            root_dir,
            cipher: self.cipher.clone(),
            customer: SandboxSide {
                db: cust_db,
                vault: cust_vault,
                logs: cust_logs,
                as2: cust_as2,
                sftp: cust_sftp,
                oftp2: cust_oftp2,
                sftp_port: cust_sftp_port,
                oftp2_port: cust_oftp2_port,
            },
            partner: SandboxSide {
                db: part_db,
                vault: part_vault,
                logs: part_logs,
                as2: part_as2,
                sftp: part_sftp,
                oftp2: part_oftp2,
                sftp_port: part_sftp_port,
                oftp2_port: part_oftp2_port,
            },
            faults,
            http_client,
            http_base_url: self.http_base_url.clone(),
            as2_base_url: self.as2_base_url.clone(),
            task_handles: Mutex::new(handles),
        });

        // Spawn Corner 4 Downstream Delivery Dispatcher (Customer Inbound -> Inbox + SFTP /outbound + HMAC Webhook)
        {
            let sbx = inst.clone();
            let h = tokio::spawn(async move {
                run_customer_corner4_dispatcher(sbx, cust_in_rx).await;
            })
            .abort_handle();
            inst.task_handles.lock().unwrap().push(h);
        }

        // Spawn Virtual Counterparty Inbound Dispatcher (Partner Inbound -> Partner Inbox + optional Auto-CONTRL back over wire!)
        {
            let sbx = inst.clone();
            let h = tokio::spawn(async move {
                run_partner_inbound_dispatcher(sbx, part_in_rx).await;
            })
            .abort_handle();
            inst.task_handles.lock().unwrap().push(h);
        }

        Ok(inst)
    }
}

/// Corner 4 Downstream Delivery: whenever the Customer Sandbox receives a verified inbound message,
/// deliver it to (1) Built-in Inbox, (2) Customer SFTP `/outbound` pickup folder, and (3) HMAC-signed Webhook!
async fn run_customer_corner4_dispatcher(
    sbx: Arc<SandboxInstance>,
    mut rx: mpsc::Receiver<(MessageRecord, Vec<u8>)>,
) {
    while let Some((rec, payload)) = rx.recv().await {
        let meta = sbx.snapshot_meta();
        let preview: String = String::from_utf8_lossy(&payload).chars().take(280).collect();

        // 1. Built-in Sandbox Inbox (always delivered)
        let inbox = DeliveryRecord {
            id: Uuid::now_v7().to_string(),
            message_uuid: rec.id.clone(),
            message_id: rec.message_id.clone(),
            protocol: rec.protocol,
            filename: rec.filename.clone(),
            doc_type: rec.doc_type.clone(),
            doc_number: rec.doc_number.clone(),
            channel: "INBOX".into(),
            target: format!("sandbox://{}/inbox", meta.slug),
            status: "DELIVERED".into(),
            http_status: None,
            latency_ms: Some(0),
            hmac_verified: None,
            headers: BTreeMap::new(),
            response_body: Some(format!("Stored in Customer Sandbox Inbox ({} bytes)", payload.len())),
            error_message: None,
            payload_preview: preview.clone(),
            delivered_at: Utc::now(),
        };
        let _ = sbx.customer.db.insert_delivery(&inbox);

        // 2. Stage decoded file into Customer SFTP `/outbound/<filename>` for test ERP SFTP polling
        if let Ok(Some(sftp_conn)) = sbx
            .customer
            .db
            .list_connections()
            .map(|v| v.into_iter().find(|c| c.protocol == Protocol::Sftp))
        {
            let out_fname = format!("{}_{}", rec.protocol.as_str().to_lowercase(), rec.filename);
            match sbx.customer.sftp.stage_outbound_file(&sftp_conn, &out_fname, &payload) {
                Ok(_) => {
                    let sftp_del = DeliveryRecord {
                        id: Uuid::now_v7().to_string(),
                        message_uuid: rec.id.clone(),
                        message_id: rec.message_id.clone(),
                        protocol: rec.protocol,
                        filename: out_fname.clone(),
                        doc_type: rec.doc_type.clone(),
                        doc_number: rec.doc_number.clone(),
                        channel: "SFTP_OUTBOUND".into(),
                        target: format!("sftp://127.0.0.1:{}/outbound/{}", sbx.customer.sftp_port, out_fname),
                        status: "DELIVERED".into(),
                        http_status: None,
                        latency_ms: Some(1),
                        hmac_verified: None,
                        headers: BTreeMap::new(),
                        response_body: Some("Atomically staged (.tmp -> final) in Customer SFTP /outbound pickup folder".into()),
                        error_message: None,
                        payload_preview: preview.clone(),
                        delivered_at: Utc::now(),
                    };
                    let _ = sbx.customer.db.insert_delivery(&sftp_del);
                }
                Err(e) => {
                    sbx.customer.logs.warn("SANDBOX", "nordgrid::sandbox::corner4", Some(&rec.message_id), format!("Failed staging SFTP /outbound: {}", e));
                }
            }
        }

        // 3. Fire HMAC-SHA256 signed Webhook POST to customer's configured webhook_url
        if !meta.webhook_url.trim().is_empty() {
            let body_json = json!({
                "event": "document.received",
                "sandbox": meta.slug,
                "environment": "TEST",
                "message_uuid": rec.id,
                "message_id": rec.message_id,
                "protocol": rec.protocol.as_str(),
                "sender_id": rec.sender_id,
                "receiver_id": rec.receiver_id,
                "filename": rec.filename,
                "doc_format": rec.doc_format,
                "doc_type": rec.doc_type,
                "doc_number": rec.doc_number,
                "payload_sha256": rec.payload_sha256,
                "payload_size": rec.payload_size,
                "payload_preview": preview,
                "payload_text": String::from_utf8_lossy(&payload),
                "received_at": rec.created_at,
            });
            let body_bytes = serde_json::to_vec(&body_json).unwrap_or_default();
            let sig = format!("sha256={}", hmac_sha256_hex(meta.webhook_secret.as_bytes(), &body_bytes));

            let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
            req_headers.insert("Content-Type".into(), "application/json".into());
            req_headers.insert("X-Nordgrid-Sandbox".into(), meta.slug.clone());
            req_headers.insert("X-Nordgrid-Protocol".into(), rec.protocol.as_str().into());
            req_headers.insert("X-Nordgrid-Message-Id".into(), rec.message_id.clone());
            req_headers.insert("X-Nordgrid-Signature-256".into(), sig.clone());

            let started = Instant::now();
            // Re-validate webhook URL & resolved DNS IPs at dispatch time to defeat DNS rebinding SSRF
            let ssrf_ok = validate_sandbox_webhook_url_resolved(&meta.webhook_url, &sbx.http_base_url, &meta.slug).await;
            let delivery = if let Err(ssrf_err) = ssrf_ok {
                DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: rec.id.clone(),
                    message_id: rec.message_id.clone(),
                    protocol: rec.protocol,
                    filename: rec.filename.clone(),
                    doc_type: rec.doc_type.clone(),
                    doc_number: rec.doc_number.clone(),
                    channel: "WEBHOOK".into(),
                    target: url_for_logs(&meta.webhook_url),
                    status: "FAILED".into(),
                    http_status: None,
                    latency_ms: Some(started.elapsed().as_millis() as i64),
                    hmac_verified: Some(false),
                    headers: req_headers,
                    response_body: None,
                    error_message: Some(format!("SSRF blocked: {}", ssrf_err)),
                    payload_preview: preview.clone(),
                    delivered_at: Utc::now(),
                }
            } else {
                let mut req_builder = sbx.http_client.post(&meta.webhook_url).body(body_bytes);
                for (k, v) in &req_headers {
                    req_builder = req_builder.header(k.as_str(), v.as_str());
                }
                match req_builder.send().await {
                    Ok(mut resp) => {
                        let status_code = resp.status();
                        let lat = started.elapsed().as_millis() as i64;
                        // Cap webhook response read to 64 KiB (prevents memory exhaustion from hostile targets)
                        let mut raw_resp = Vec::new();
                        while let Ok(Some(chunk)) = resp.chunk().await {
                            let take = (64 * 1024usize).saturating_sub(raw_resp.len());
                            if take == 0 {
                                break;
                            }
                            raw_resp.extend_from_slice(&chunk[..chunk.len().min(take)]);
                        }
                        let resp_text = String::from_utf8_lossy(&raw_resp).to_string();
                        let hmac_ack = serde_json::from_str::<Value>(&resp_text)
                            .ok()
                            .and_then(|v| v["hmac_verified"].as_bool());
                        DeliveryRecord {
                            id: Uuid::now_v7().to_string(),
                            message_uuid: rec.id.clone(),
                            message_id: rec.message_id.clone(),
                            protocol: rec.protocol,
                            filename: rec.filename.clone(),
                            doc_type: rec.doc_type.clone(),
                            doc_number: rec.doc_number.clone(),
                            channel: "WEBHOOK".into(),
                            target: url_for_logs(&meta.webhook_url),
                            status: if status_code.is_success() { "DELIVERED".into() } else { "FAILED".into() },
                            http_status: Some(status_code.as_u16() as i64),
                            latency_ms: Some(lat),
                            hmac_verified: hmac_ack,
                            headers: req_headers,
                            response_body: Some(resp_text.chars().take(500).collect()),
                            error_message: if status_code.is_success() { None } else { Some(format!("HTTP {}", status_code)) },
                            payload_preview: preview.clone(),
                            delivered_at: Utc::now(),
                        }
                    }
                    Err(e) => DeliveryRecord {
                        id: Uuid::now_v7().to_string(),
                        message_uuid: rec.id.clone(),
                        message_id: rec.message_id.clone(),
                        protocol: rec.protocol,
                        filename: rec.filename.clone(),
                        doc_type: rec.doc_type.clone(),
                        doc_number: rec.doc_number.clone(),
                        channel: "WEBHOOK".into(),
                        target: url_for_logs(&meta.webhook_url),
                        status: "FAILED".into(),
                        http_status: None,
                        latency_ms: Some(started.elapsed().as_millis() as i64),
                        hmac_verified: None,
                        headers: req_headers,
                        response_body: None,
                        error_message: Some(e.without_url().to_string()),
                        payload_preview: preview.clone(),
                        delivered_at: Utc::now(),
                    },
                }
            };

            let _ = sbx.customer.db.insert_delivery(&delivery);
            let _ = sbx.customer.db.add_event(
                &rec.id,
                "CORNER4_WEBHOOK",
                format!(
                    "Webhook POST {} -> {} ({}ms)",
                    delivery.target,
                    delivery.status,
                    delivery.latency_ms.unwrap_or(0)
                ),
            );
            sbx.customer.logs.info(
                "WEBHOOK",
                "nordgrid::sandbox::corner4",
                Some(&rec.message_id),
                format!(
                    "Corner 4 Webhook {} -> {} (HTTP {:?}, {}ms)",
                    delivery.target,
                    delivery.status,
                    delivery.http_status,
                    delivery.latency_ms.unwrap_or(0)
                ),
            );
        }
    }
}

/// Virtual Counterparty Inbound Handler: records "What Partner Received" and optionally fires a real
/// EDIFACT CONTRL business acknowledgement back over the same wire protocol to the Customer Sandbox!
async fn run_partner_inbound_dispatcher(
    sbx: Arc<SandboxInstance>,
    mut rx: mpsc::Receiver<(MessageRecord, Vec<u8>)>,
) {
    while let Some((rec, payload)) = rx.recv().await {
        let meta = sbx.snapshot_meta();
        let preview: String = String::from_utf8_lossy(&payload).chars().take(280).collect();

        let partner_inbox = DeliveryRecord {
            id: Uuid::now_v7().to_string(),
            message_uuid: rec.id.clone(),
            message_id: rec.message_id.clone(),
            protocol: rec.protocol,
            filename: rec.filename.clone(),
            doc_type: rec.doc_type.clone(),
            doc_number: rec.doc_number.clone(),
            channel: "PARTNER_INBOX".into(),
            target: format!("partner-sim://{}/received", meta.slug),
            status: "DELIVERED".into(),
            http_status: None,
            latency_ms: Some(0),
            hmac_verified: None,
            headers: rec.headers.clone(),
            response_body: Some(format!("Verified & accepted by Virtual Counterparty ({} bytes)", payload.len())),
            error_message: None,
            payload_preview: preview,
            delivered_at: Utc::now(),
        };
        let _ = sbx.partner.db.insert_delivery(&partner_inbox);

        // Optional Auto-CONTRL: if EDIFACT (and not already CONTRL), send real EDIFACT CONTRL back to Customer!
        let fault = sbx.faults.read().unwrap().clone();
        let has_blocking_fault = fault.as2_unsigned_mdn || fault.as2_corrupt_mic || fault.as2_http_500 || fault.oftp2_corrupt_eerp || fault.oftp2_reject_auth;
        if meta.auto_contrl && !has_blocking_fault && rec.doc_format == "EDIFACT" && rec.doc_type != "CONTRL" {
            let sbx_clone = sbx.clone();
            let proto = rec.protocol;
            let orig_doc = rec.doc_number.clone();
            let parsed = summarize(&payload, &rec.content_type);
            let contrl_edi = generate_edifact_contrl(&parsed);
            tokio::spawn(async move {
                // Short yield so the outbound MDN/EERP completes cleanly before the inbound CONTRL arrives
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                if let Ok(Some(conn)) = sbx_clone
                    .partner
                    .db
                    .list_connections()
                    .map(|v| v.into_iter().find(|c| c.protocol == proto))
                {
                    let fname = format!("CONTRL_{}.edi", sanitize_slug(&orig_doc));
                    sbx_clone.partner.logs.info(
                        proto.as_str(),
                        "nordgrid::sandbox::auto_contrl",
                        None,
                        format!("Virtual Counterparty sending automatic EDIFACT CONTRL '{}' back to customer over {}", fname, proto.as_str()),
                    );
                    let _ = match proto {
                        Protocol::As2 => sbx_clone.partner.as2.send_message(&conn, &fname, "application/EDIFACT", contrl_edi.as_bytes()).await,
                        Protocol::Sftp => sbx_clone.partner.sftp.send_message(&conn, &fname, "application/EDIFACT", contrl_edi.as_bytes()).await,
                        Protocol::Oftp2 => sbx_clone.partner.oftp2.send_message(&conn, &fname, "application/EDIFACT", contrl_edi.as_bytes()).await,
                    };
                }
            });
        }
    }
}

fn seed_asymmetric_certs(cust_db: &Database, part_db: &Database, meta: &SandboxMeta) -> Result<()> {
    // 1. Customer local X.509 RSA-2048 cert (private key ONLY in cust_db; public-only in part_db!)
    if cust_db.get_certificate_by_alias("customer-local")?.is_none() {
        let cust_full = generate_x509_rsa(
            "customer-local",
            &format!("as2.{}.test.nordgrid.local", meta.slug),
            &format!("{} [TEST ONLY]", meta.customer_name),
            90,
            "x509_local",
        )?;
        let mut cust_pub = cust_full.redacted();
        cust_pub.id = Uuid::now_v7().to_string();
        cust_pub.kind = "x509_partner".into();
        cust_pub.has_private_key = false;

        cust_db.upsert_certificate(&cust_full)?;
        part_db.upsert_certificate(&cust_pub)?;
    }

    // 2. Virtual Partner primary X.509 RSA-2048 cert (private key ONLY in part_db; public-only in cust_db!)
    if part_db.get_certificate_by_alias("virtual-partner")?.is_none() {
        let part_full = generate_x509_rsa(
            "virtual-partner",
            &format!("partner.{}.test.nordgrid.local", meta.slug),
            "Virtual Counterparty Simulator [TEST ONLY]",
            90,
            "x509_local",
        )?;
        let mut part_pub = part_full.redacted();
        part_pub.id = Uuid::now_v7().to_string();
        part_pub.kind = "x509_partner".into();
        part_pub.has_private_key = false;

        part_db.upsert_certificate(&part_full)?;
        cust_db.upsert_certificate(&part_pub)?;
    }

    // 3. Virtual Partner fallback X.509 cert for testing zero-downtime cert rotation!
    if part_db.get_certificate_by_alias("virtual-partner-fallback")?.is_none() {
        let fb_full = generate_x509_rsa(
            "virtual-partner-fallback",
            &format!("partner-next.{}.test.nordgrid.local", meta.slug),
            "Virtual Counterparty Rotation [TEST ONLY]",
            90,
            "x509_local",
        )?;
        let mut fb_pub = fb_full.redacted();
        fb_pub.id = Uuid::now_v7().to_string();
        fb_pub.kind = "x509_partner".into();
        fb_pub.has_private_key = false;

        part_db.upsert_certificate(&fb_full)?;
        cust_db.upsert_certificate(&fb_pub)?;
    }

    // 4. Customer SSH Ed25519 client key (private key ONLY in cust_db; public-only in part_db!)
    if cust_db.get_certificate_by_alias("customer-sftp-client")?.is_none() {
        let ssh_full = generate_ssh_ed25519(
            "customer-sftp-client",
            "ssh_local",
            &format!("customer@{}.test.nordgrid", meta.slug),
        )?;
        let mut ssh_pub = ssh_full.redacted();
        ssh_pub.id = Uuid::now_v7().to_string();
        ssh_pub.kind = "ssh_partner".into();
        ssh_pub.has_private_key = false;

        cust_db.upsert_certificate(&ssh_full)?;
        part_db.upsert_certificate(&ssh_pub)?;
    }

    // 5. Virtual Partner SSH Ed25519 client key (private key ONLY in part_db; public-only in cust_db!)
    if part_db.get_certificate_by_alias("virtual-partner-sftp")?.is_none() {
        let ssh_full = generate_ssh_ed25519(
            "virtual-partner-sftp",
            "ssh_local",
            &format!("partner@{}.test.nordgrid", meta.slug),
        )?;
        let mut ssh_pub = ssh_full.redacted();
        ssh_pub.id = Uuid::now_v7().to_string();
        ssh_pub.kind = "ssh_partner".into();
        ssh_pub.has_private_key = false;

        part_db.upsert_certificate(&ssh_full)?;
        cust_db.upsert_certificate(&ssh_pub)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seed_mirrored_connections(
    cust_db: &Database,
    part_db: &Database,
    meta: &SandboxMeta,
    as2_base_url: &str,
    cust_sftp_port: u16,
    part_sftp_port: u16,
    cust_oftp2_port: u16,
    part_oftp2_port: u16,
) -> Result<()> {
    let id_tag = slug_to_id(&meta.slug);
    let compact_tag: String = id_tag.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    let cust_as2_id = format!("{}_TEST", id_tag);
    let part_as2_id = format!("SIM_{}", id_tag);
    let cust_ssid = format!("O0013{}TST", compact_tag);
    let part_ssid = format!("O0013{}SIM", compact_tag);
    let sftp_user = format!("sbx_{}", meta.slug.replace('-', "_"));

    let cust_ssh_pub = part_db
        .get_certificate_by_alias("customer-sftp-client")?
        .map(|c| c.pem_cert);
    let part_ssh_pub = cust_db
        .get_certificate_by_alias("virtual-partner-sftp")?
        .map(|c| c.pem_cert);

    // Upsert/update ports on restart so restored sandboxes stay wired to their freshly bound ephemeral ports!
    let existing_cust = cust_db.list_connections()?;
    let existing_part = part_db.list_connections()?;

    // ---- AS2 ----
    let mut c_as2 = existing_cust
        .iter()
        .find(|c| c.protocol == Protocol::As2)
        .cloned()
        .unwrap_or_else(|| PartnerConnection::new_default("Virtual Partner (AS2 Test)".into(), Protocol::As2));
    c_as2.description = "Asymmetric AS2 1.2 sandbox link -> Virtual Counterparty (separate keypairs, signed MDN + fallback rotation cert)".into();
    c_as2.local_id = cust_as2_id.clone();
    c_as2.remote_id = part_as2_id.clone();
    c_as2.endpoint_url = format!("{}/sandbox/{}/partner/as2", as2_base_url, meta.slug);
    c_as2.async_mdn_url = Some(format!("{}/sandbox/{}/customer/as2/mdn", as2_base_url, meta.slug));
    c_as2.partner_async_mdn_url = Some(format!("{}/sandbox/{}/partner/as2/mdn", as2_base_url, meta.slug));
    c_as2.local_cert_alias = Some("customer-local".into());
    c_as2.partner_cert_alias = Some("virtual-partner".into());
    c_as2.partner_fallback_cert_alias = Some("virtual-partner-fallback".into());
    cust_db.upsert_connection(&c_as2)?;

    let mut p_as2 = existing_part
        .iter()
        .find(|c| c.protocol == Protocol::As2)
        .cloned()
        .unwrap_or_else(|| PartnerConnection::new_default(format!("{} (AS2 Test)", meta.customer_name), Protocol::As2));
    p_as2.description = "Virtual Counterparty -> Customer Sandbox AS2 1.2 link".into();
    p_as2.local_id = part_as2_id.clone();
    p_as2.remote_id = cust_as2_id.clone();
    p_as2.endpoint_url = format!("{}/sandbox/{}/customer/as2", as2_base_url, meta.slug);
    p_as2.async_mdn_url = Some(format!("{}/sandbox/{}/partner/as2/mdn", as2_base_url, meta.slug));
    p_as2.partner_async_mdn_url = Some(format!("{}/sandbox/{}/customer/as2/mdn", as2_base_url, meta.slug));
    p_as2.local_cert_alias = Some("virtual-partner".into());
    p_as2.partner_cert_alias = Some("customer-local".into());
    part_db.upsert_connection(&p_as2)?;

    // ---- SFTP (SSH-Key-Only Mutual Auth!) ----
    let mut c_sftp = existing_cust
        .iter()
        .find(|c| c.protocol == Protocol::Sftp)
        .cloned()
        .unwrap_or_else(|| PartnerConnection::new_default("Virtual Partner (SFTP Test)".into(), Protocol::Sftp));
    c_sftp.description = "Hardened SSH-Key-Only SFTP sandbox -> Virtual Counterparty (atomic .tmp -> rename)".into();
    c_sftp.local_id = cust_as2_id.clone();
    c_sftp.remote_id = part_as2_id.clone();
    c_sftp.endpoint_url = format!("sftp://127.0.0.1:{}", part_sftp_port);
    c_sftp.sftp_host = Some("127.0.0.1".into());
    c_sftp.sftp_port = Some(part_sftp_port);
    c_sftp.sftp_username = Some(sftp_user.clone());
    c_sftp.sftp_password = None;
    c_sftp.sftp_public_key = part_ssh_pub;
    c_sftp.local_cert_alias = Some("customer-sftp-client".into());
    c_sftp.sftp_allowed_ips = vec!["127.0.0.1/32".into(), "::1/128".into()];
    c_sftp.sftp_require_pubkey = true;
    cust_db.upsert_connection(&c_sftp)?;

    let mut p_sftp = existing_part
        .iter()
        .find(|c| c.protocol == Protocol::Sftp)
        .cloned()
        .unwrap_or_else(|| PartnerConnection::new_default(format!("{} (SFTP Test)", meta.customer_name), Protocol::Sftp));
    p_sftp.description = "Virtual Counterparty -> Customer Sandbox SFTP (SSH-Key-Only)".into();
    p_sftp.local_id = part_as2_id.clone();
    p_sftp.remote_id = cust_as2_id.clone();
    p_sftp.endpoint_url = format!("sftp://127.0.0.1:{}", cust_sftp_port);
    p_sftp.sftp_host = Some("127.0.0.1".into());
    p_sftp.sftp_port = Some(cust_sftp_port);
    p_sftp.sftp_username = Some(sftp_user);
    p_sftp.sftp_password = None;
    p_sftp.sftp_public_key = cust_ssh_pub;
    p_sftp.local_cert_alias = Some("virtual-partner-sftp".into());
    p_sftp.sftp_allowed_ips = vec!["127.0.0.1/32".into(), "::1/128".into()];
    p_sftp.sftp_require_pubkey = true;
    part_db.upsert_connection(&p_sftp)?;

    // ---- OFTP2 ----
    let mut c_oftp = existing_cust
        .iter()
        .find(|c| c.protocol == Protocol::Oftp2)
        .cloned()
        .unwrap_or_else(|| PartnerConnection::new_default("Virtual Partner (OFTP2 Test)".into(), Protocol::Oftp2));
    c_oftp.description = "Asymmetric RFC 5024 OFTP2 sandbox -> Virtual Counterparty (CMS encrypted + signed EERP)".into();
    c_oftp.local_id = cust_ssid.clone();
    c_oftp.remote_id = part_ssid.clone();
    c_oftp.endpoint_url = format!("oftp2://127.0.0.1:{}", part_oftp2_port);
    c_oftp.oftp2_host = Some("127.0.0.1".into());
    c_oftp.oftp2_port = Some(part_oftp2_port);
    c_oftp.oftp2_local_ssid = Some(cust_ssid.clone());
    c_oftp.oftp2_remote_ssid = Some(part_ssid.clone());
    c_oftp.oftp2_password = Some("NGRDTST".into());
    c_oftp.oftp2_use_tls = false; // Stays on this computer
    c_oftp.local_cert_alias = Some("customer-local".into());
    c_oftp.partner_cert_alias = Some("virtual-partner".into());
    c_oftp.partner_fallback_cert_alias = Some("virtual-partner-fallback".into());
    c_oftp.oftp2_sign_eerp = true;
    cust_db.upsert_connection(&c_oftp)?;

    let mut p_oftp = existing_part
        .iter()
        .find(|c| c.protocol == Protocol::Oftp2)
        .cloned()
        .unwrap_or_else(|| PartnerConnection::new_default(format!("{} (OFTP2 Test)", meta.customer_name), Protocol::Oftp2));
    p_oftp.description = "Virtual Counterparty -> Customer Sandbox OFTP2 link".into();
    p_oftp.local_id = part_ssid.clone();
    p_oftp.remote_id = cust_ssid.clone();
    p_oftp.endpoint_url = format!("oftp2://127.0.0.1:{}", cust_oftp2_port);
    p_oftp.oftp2_host = Some("127.0.0.1".into());
    p_oftp.oftp2_port = Some(cust_oftp2_port);
    p_oftp.oftp2_local_ssid = Some(part_ssid);
    p_oftp.oftp2_remote_ssid = Some(cust_ssid);
    p_oftp.oftp2_password = Some("NGRDTST".into());
    p_oftp.oftp2_use_tls = false;
    p_oftp.local_cert_alias = Some("virtual-partner".into());
    p_oftp.partner_cert_alias = Some("customer-local".into());
    p_oftp.oftp2_sign_eerp = true;
    part_db.upsert_connection(&p_oftp)?;

    Ok(())
}

fn resolve_payload(proto: Protocol, req: &SandboxSendReq) -> (String, String, String) {
    let doc_num = format!("SBX-{}", &Uuid::new_v4().to_string()[..6].to_uppercase());
    if let Some(ref custom) = req.payload {
        if !custom.trim().is_empty() {
            let ct = req.content_type.clone().unwrap_or_else(|| {
                if custom.trim_start().starts_with('<') {
                    "application/xml".into()
                } else {
                    "application/EDIFACT".into()
                }
            });
            let fname = req.filename.clone().unwrap_or_else(|| format!("{}_CUSTOM.edi", doc_num));
            return (fname, ct, custom.clone());
        }
    }
    let tpl = req.template.as_deref().unwrap_or(match proto {
        Protocol::As2 => "orders",
        Protocol::Sftp => "ubl",
        Protocol::Oftp2 => "desadv",
    });
    match tpl.to_lowercase().as_str() {
        "desadv" | "edifact_desadv" => (
            req.filename.clone().unwrap_or_else(|| format!("{}_DESADV.edi", doc_num)),
            req.content_type.clone().unwrap_or_else(|| "application/EDIFACT".into()),
            sample_edifact_desadv(&doc_num),
        ),
        "ubl" | "peppol" | "peppol_invoice" | "invoice" => (
            req.filename.clone().unwrap_or_else(|| format!("{}_PEPPOL_INVOICE.xml", doc_num)),
            req.content_type.clone().unwrap_or_else(|| "application/xml".into()),
            sample_peppol_invoice(&doc_num),
        ),
        "x12" | "x12_850" => (
            req.filename.clone().unwrap_or_else(|| format!("{}_X12_850.x12", doc_num)),
            req.content_type.clone().unwrap_or_else(|| "application/EDI-X12".into()),
            format!(
                "ISA*00*          *00*          *ZZ*SANDBOX        *ZZ*PARTNER        *261221*1400*U*00401*000000101*0*T*>~\nGS*PO*SANDBOX*PARTNER*20261221*1400*101*X*004010~\nST*850*0001~\nBEG*00*SA*{}**20261221~\nPO1*1*50*EA*199.00**VP*NG-TEST-01~\nCTT*1~\nSE*5*0001~\nGE*1*101~\nIEA*1*000000101~\n",
                doc_num
            ),
        ),
        _ => (
            req.filename.clone().unwrap_or_else(|| format!("{}_ORDERS.edi", doc_num)),
            req.content_type.clone().unwrap_or_else(|| "application/EDIFACT".into()),
            sample_edifact_orders(&doc_num),
        ),
    }
}

pub fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.trim().to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 24 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn slug_to_id(slug: &str) -> String {
    slug.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
        .take(14)
        .collect()
}

fn normalize_http_base(bind_addr: &str) -> String {
    let addr = bind_addr.trim();
    let host_port = if let Some(rest) = addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{}", rest)
    } else if let Some(rest) = addr.strip_prefix("[::]:") {
        format!("127.0.0.1:{}", rest)
    } else {
        addr.to_string()
    };
    if host_port.starts_with("http://") || host_port.starts_with("https://") {
        host_port.trim_end_matches('/').to_string()
    } else {
        format!("http://{}", host_port)
    }
}

/// Standard RFC 2104 HMAC-SHA256 hex digest using existing `sha2::Sha256` (zero extra deps).
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut k_pad = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_pad[..digest.len()].copy_from_slice(&digest);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        i_key_pad[i] ^= k_pad[i];
        o_key_pad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_blocked_ssrf_ip(ip: std::net::IpAddr) -> bool {
    let norm = nordgrid_core::ip_filter::normalize_ip(ip);
    match norm {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

/// Validates sandbox Corner 4 `webhook_url` using `reqwest::Url::parse` to prevent SSRF against
/// loopback, RFC 1918 private, link-local, metadata, or non-HTTP(S) targets while allowing the
/// sandbox's own built-in `/webhook-sink` endpoint.
fn validate_sandbox_webhook_url(raw_url: &str, http_base_url: &str, slug: &str) -> Result<()> {
    let url = raw_url.trim();
    let builtin_sink = format!("{}/api/sandboxes/{}/webhook-sink", http_base_url, slug);
    if url == builtin_sink {
        return Ok(());
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| anyhow!("invalid webhook_url: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("webhook_url must use http:// or https://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("webhook_url must not contain embedded credentials");
    }
    let Some(host_raw) = parsed.host_str() else {
        bail!("webhook_url is missing a hostname");
    };
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        if is_blocked_ssrf_ip(ip) {
            bail!("webhook_url IP '{}' is blocked by SSRF protection", ip);
        }
    } else {
        let clean = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty()
            || clean == "localhost"
            || clean.ends_with(".localhost")
            || clean == "metadata.google.internal"
            || clean == "metadata"
        {
            bail!("webhook_url host '{}' is blocked by SSRF protection", host_raw);
        }
    }
    Ok(())
}

async fn validate_sandbox_webhook_url_resolved(raw_url: &str, http_base_url: &str, slug: &str) -> Result<()> {
    let url = raw_url.trim();
    let builtin_sink = format!("{}/api/sandboxes/{}/webhook-sink", http_base_url, slug);
    if url == builtin_sink {
        return Ok(());
    }
    validate_sandbox_webhook_url(url, http_base_url, slug)?;
    let parsed = reqwest::Url::parse(url)?;
    let host_str = parsed.host_str().ok_or_else(|| anyhow!("missing webhook host"))?;
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs = tokio::net::lookup_host((host_str, port))
        .await
        .map_err(|e| anyhow!("DNS resolution failed for webhook host '{}': {}", host_str, e))?;
    for addr in addrs {
        if is_blocked_ssrf_ip(addr.ip()) {
            bail!("webhook host '{}' resolved to blocked internal IP {}", host_str, addr.ip());
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused_hashmap_check(_: HashMap<String, String>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_one_process_runs_the_sandboxes_of_a_data_folder() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-claim-{}", Uuid::new_v4().simple()));
        let manager = || SandboxManager::new(&dir, "127.0.0.1:8080", "127.0.0.1:10080", LogHub::new(dir.join("logs")).unwrap(), None).unwrap();
        let server = manager().claim().unwrap();
        let lock_path = dir.join("sandboxes").join("in-use.lock");
        let past = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        server.set_modified(past).unwrap();

        let other = manager();
        assert!(other.claim().is_err());
        assert_eq!(fs::metadata(&lock_path).unwrap().modified().unwrap(), past);
        assert_eq!(other.load_existing().await.unwrap(), 0);

        // Even when another process owns the folder and this manager did not load_existing(),
        // create() must refuse to overwrite an existing sandbox on disk.
        let existing_dir = dir.join("sandboxes").join("acme");
        fs::create_dir_all(&existing_dir).unwrap();
        fs::write(existing_dir.join("sandbox.json"), b"{\"slug\":\"acme\"}").unwrap();
        let err = other
            .create(CreateSandboxReq {
                customer_name: "Acme".into(),
                slug: Some("acme".into()),
                webhook_url: None,
                auto_contrl: None,
            })
            .await
            .err()
            .expect("expected duplicate slug error");
        assert!(err.to_string().contains("already exists"), "{err}");
        assert_eq!(fs::read(existing_dir.join("sandbox.json")).unwrap(), b"{\"slug\":\"acme\"}");

        drop(server);
        manager().claim().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn webhook_ssrf_blocks_bypasses_and_allows_builtin_sink() {
        let base = "http://127.0.0.1:8080";
        let slug = "acme";
        assert!(validate_sandbox_webhook_url("http://127.0.0.1:8080/api/sandboxes/acme/webhook-sink", base, slug).is_ok());
        assert!(validate_sandbox_webhook_url("https://webhooks.example.com/edi", base, slug).is_ok());

        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254#@example.com/",
            "http://169.254.169.254?@example.com/",
            "http://2852039166/",
            "http://[fe80::1]/",
            "http://[::1]:8080/api/connections",
            "http://[::ffff:169.254.169.254]/",
            "http://127.0.0.1:8080/api/connections",
            "http://10.0.0.1/internal",
            "http://metadata.google.internal./",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_sandbox_webhook_url(bad, base, slug).is_err(),
                "SSRF guard should have blocked: {}",
                bad
            );
        }
    }

    /// `readiness_checks` as it was when it read whole messages.
    fn old_readiness_checks(sbx: &SandboxInstance) -> Vec<ReadinessCheck> {
        let cust_msgs = sbx
            .customer
            .db
            .list_messages(&MessageFilter {
                limit: Some(500),
                ..Default::default()
            })
            .unwrap_or_default();
        let part_msgs = sbx
            .partner
            .db
            .list_messages(&MessageFilter {
                limit: Some(500),
                ..Default::default()
            })
            .unwrap_or_default();
        let deliveries = sbx.customer.db.list_deliveries(200).unwrap_or_default();

        let as2_out_ok = cust_msgs
            .iter()
            .any(|m| m.protocol == Protocol::As2 && m.direction == Direction::Outbound && m.status == MessageStatus::Delivered);
        let as2_partner_in = part_msgs
            .iter()
            .any(|m| m.protocol == Protocol::As2 && m.direction == Direction::Inbound && m.status == MessageStatus::Received);

        let sftp_out_ok = cust_msgs
            .iter()
            .any(|m| m.protocol == Protocol::Sftp && m.direction == Direction::Outbound && m.status == MessageStatus::Delivered);
        let sftp_partner_in = part_msgs
            .iter()
            .any(|m| m.protocol == Protocol::Sftp && m.direction == Direction::Inbound && m.status == MessageStatus::Received);

        let oftp2_out_ok = cust_msgs
            .iter()
            .any(|m| m.protocol == Protocol::Oftp2 && m.direction == Direction::Outbound && m.status == MessageStatus::Delivered);
        let oftp2_partner_in = part_msgs
            .iter()
            .any(|m| m.protocol == Protocol::Oftp2 && m.direction == Direction::Inbound && m.status == MessageStatus::Received);

        let cust_inbound_ok = cust_msgs
            .iter()
            .any(|m| m.direction == Direction::Inbound && m.status == MessageStatus::Received);
        let webhook_ok = deliveries
            .iter()
            .any(|d| (d.channel == "WEBHOOK" || d.channel == "WEBHOOK_SINK") && d.status == "DELIVERED");
        let sftp_pickup_ok = deliveries
            .iter()
            .any(|d| d.channel == "SFTP_OUTBOUND" && d.status == "DELIVERED");

        let replay_blocked = cust_msgs.iter().any(|m| m.status == MessageStatus::Duplicate)
            || part_msgs.iter().any(|m| m.status == MessageStatus::Duplicate);

        vec![
            ReadinessCheck {
                id: "as2_e2e".into(),
                title: "AS2 1.2 Send -> Signed MDN & MIC".into(),
                passed: as2_out_ok && as2_partner_in,
                detail: if as2_out_ok && as2_partner_in {
                    "Asymmetric CMS sign/encrypt + signed MDN & MIC verified across separate keys".into()
                } else {
                    "Run an AS2 Outbound test to verify signed MDN & MIC match".into()
                },
            },
            ReadinessCheck {
                id: "sftp_e2e".into(),
                title: "SFTP SSH-Key-Only Atomic Transfer".into(),
                passed: sftp_out_ok && sftp_partner_in,
                detail: if sftp_out_ok && sftp_partner_in {
                    "Ed25519 SSH-key-only auth + .tmp -> rename commit verified".into()
                } else {
                    "Run an SFTP Outbound test to verify SSH-key-only atomic transfer".into()
                },
            },
            ReadinessCheck {
                id: "oftp2_e2e".into(),
                title: "OFTP2 CMS + Signed EERP Receipt".into(),
                passed: oftp2_out_ok && oftp2_partner_in,
                detail: if oftp2_out_ok && oftp2_partner_in {
                    "RFC 5024 SSID/SFID/DATA + CMS decrypt + signed EERP verified".into()
                } else {
                    "Run an OFTP2 Outbound test to verify signed EERP".into()
                },
            },
            ReadinessCheck {
                id: "corner4_receive".into(),
                title: "Inbound Receive -> Corner 4 Delivery".into(),
                passed: cust_inbound_ok && (webhook_ok || sftp_pickup_ok),
                detail: if cust_inbound_ok && webhook_ok && sftp_pickup_ok {
                    "Inbound doc verified, HMAC webhook delivered (2xx), and staged to SFTP /outbound".into()
                } else if cust_inbound_ok {
                    "Inbound doc received by gateway; awaiting Corner 4 webhook/pickup delivery".into()
                } else {
                    "Trigger 'Simulate Partner Send' (or Auto-CONTRL) to test inbound -> Corner 4 receive".into()
                },
            },
            ReadinessCheck {
                id: "replay_guard".into(),
                title: "Duplicate Message-ID Replay Blocked".into(),
                passed: replay_blocked,
                detail: if replay_blocked {
                    "Atomic dedup blocked replay and returned cached signed MDN".into()
                } else {
                    "Run 'Test Duplicate Replay' to verify replay protection".into()
                },
            },
        ]
    }

    /// The counts as they were when `summary` read whole messages. The other fields do not depend on messages.
    fn old_summary(sbx: &SandboxInstance) -> SandboxSummary {
        let messages = |side: &SandboxSide| {
            let filter = MessageFilter { limit: Some(500), ..Default::default() };
            side.db.list_messages(&filter).map(|v| v.len()).unwrap_or(0)
        };
        let checks = old_readiness_checks(sbx);
        SandboxSummary {
            customer_messages: messages(&sbx.customer),
            partner_messages: messages(&sbx.partner),
            deliveries: sbx.customer.db.list_deliveries(200).map(|v| v.len()).unwrap_or(0),
            readiness_passed: checks.iter().filter(|c| c.passed).count(),
            readiness_total: checks.len(),
            ..sbx.summary()
        }
    }

    /// Fills one side with random rows. One row in `rare` matters to a check, and many share a time, so that it often
    /// depends on the exact rows within the limit whether a check passes. Each bit of `never` keeps one check from passing.
    fn fill(conn: &rusqlite::Connection, never: usize, rare: usize, rnd: &mut impl FnMut(usize) -> usize) {
        const TIMES: [&str; 4] = ["2026-01-01T00:00:00+00:00", "2026-01-02T00:00:00+00:00", "2026-01-02T00:00:00.5+00:00", "2026-01-03T00:00:00+00:00"];
        conn.execute_batch("BEGIN; DELETE FROM messages; DELETE FROM deliveries").unwrap();
        let sizes = [0, 1, 30, 60, 199, 200, 201, 260, 499, 500, 501, 700];
        let (messages, deliveries) = (sizes[rnd(sizes.len())], sizes[rnd(8)]);
        let any_case = |s: &str, n: usize| match n {
            0 => s.to_lowercase(),
            1 => s[..1].to_string() + &s[1..].to_lowercase(),
            _ => s.to_string(),
        };
        let mut add_message = conn.prepare(
            "INSERT INTO messages (id, protocol, direction, status, partner_name, message_id, sender_id, receiver_id, filename,
                content_type, payload_size, payload_sha256, doc_format, doc_type, doc_number, control_ref, headers_json,
                metadata_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, '', '', '', '', '', '', 0, '', '', '', '', '', '{}', '{}', ?5, ?5)",
        ).unwrap();
        for _ in 0..messages {
            // The last of each is unknown, and counts as AS2 and as outbound.
            let (protocol, direction) = (rnd(4), rnd(3));
            let mut status = ["SENT", "FAILED", "PENDING", "UNKNOWN"][rnd(4)];
            if rnd(rare) == 0 {
                status = ["RECEIVED", "DELIVERED", "DUPLICATE"][rnd(3)];
                if (status == "DELIVERED" && direction != 0 && never >> (protocol % 3) & 1 == 1)
                    || (status == "DUPLICATE" && never >> 4 & 1 == 1)
                {
                    status = "FAILED";
                }
            }
            add_message.execute([
                Uuid::new_v4().to_string(),
                any_case(["AS2", "SFTP", "OFTP2", "OTHER"][protocol], rnd(5)),
                any_case(["INBOUND", "OUTBOUND", "OTHER"][direction], rnd(5)),
                any_case(status, rnd(5)),
                TIMES[rnd(4)].to_string(),
            ]).unwrap();
        }
        let mut add_delivery = conn.prepare(
            "INSERT INTO deliveries (id, message_uuid, message_id, protocol, filename, doc_type, doc_number, channel, target,
                status, headers_json, payload_preview, delivered_at)
             VALUES (?1, '', '', 'AS2', '', '', '', ?2, '', ?3, '{}', '', ?4)",
        ).unwrap();
        for _ in 0..deliveries {
            add_delivery.execute([
                Uuid::new_v4().to_string(),
                any_case(["WEBHOOK", "WEBHOOK_SINK", "SFTP_OUTBOUND", "INBOX"][rnd(4)], rnd(5)),
                any_case(if rnd(rare) == 0 && never >> 3 & 1 == 0 { "DELIVERED" } else { "FAILED" }, rnd(5)),
                TIMES[rnd(4)].to_string(),
            ]).unwrap();
        }
        conn.execute_batch("COMMIT").unwrap();
    }

    #[tokio::test]
    async fn the_list_is_the_same_as_when_it_read_whole_messages() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("ng-sandbox-list-{}", Uuid::new_v4()));
        let manager = SandboxManager::new(&dir, "127.0.0.1:1", "127.0.0.1:2", LogHub::new(dir.join("logs")).unwrap(), None).unwrap();
        let req = CreateSandboxReq { customer_name: "Acme".into(), slug: None, webhook_url: None, auto_contrl: None };
        let sbx = manager.create(req).await.unwrap();
        let sides = ["customer", "partner"].map(|side| {
            let conn = rusqlite::Connection::open(sbx.root_dir.join(side).join("nordgrid.sqlite")).unwrap();
            conn.execute_batch("PRAGMA synchronous = OFF").unwrap();
            conn
        });

        let mut seed = 7u64;
        let mut rnd = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let mut seen = std::collections::BTreeSet::new();
        for round in 0..384 {
            if round == 192 {
                // An index with every column that the list needs must not change which rows it takes.
                for conn in &sides {
                    conn.execute_batch(
                        "CREATE INDEX all_columns ON messages (UPPER(status), created_at DESC, protocol, direction, status);
                         CREATE INDEX all_columns_too ON deliveries (UPPER(status), delivered_at DESC, channel, status)",
                    ).unwrap();
                }
            }
            for conn in &sides {
                fill(conn, round % 32, [1, 3, 30, 300][round / 32 % 4], &mut rnd);
            }
            // The very same rows in the same order, also among those of the same time.
            for side in [&sbx.customer, &sbx.partner] {
                let filter = MessageFilter { limit: Some(500), ..Default::default() };
                let messages: Vec<_> =
                    side.db.list_messages(&filter).unwrap().into_iter().map(|m| (m.protocol, m.direction, m.status)).collect();
                assert!(side.db.recent_message_states(500).unwrap() == messages, "round {round}");
                let deliveries: Vec<_> = side.db.list_deliveries(200).unwrap().into_iter().map(|d| (d.channel, d.status)).collect();
                assert!(side.db.recent_delivery_states(200).unwrap() == deliveries, "round {round}");
            }
            let checks = sbx.readiness_checks();
            assert_eq!(
                serde_json::to_string(&manager.list()).unwrap(),
                serde_json::to_string(&[old_summary(&sbx)]).unwrap(),
                "round {round}"
            );
            assert_eq!(
                serde_json::to_string(&checks).unwrap(),
                serde_json::to_string(&old_readiness_checks(&sbx)).unwrap(),
                "round {round}"
            );
            seen.insert(checks.iter().map(|c| c.passed).collect::<Vec<_>>());
        }
        assert_eq!(seen.len(), 32, "every combination of passed and failed checks");

        // Limits are clamped the same way as list_messages / list_deliveries, and summary/readiness_checks
        // must only read the projected state columns rather than full message/delivery rows.
        sides[0].execute_batch(
            "BEGIN;
             DELETE FROM messages;
             DELETE FROM deliveries;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1005)
             INSERT INTO messages (id, protocol, direction, status, partner_name, message_id, sender_id, receiver_id, filename,
                 content_type, payload_size, payload_sha256, doc_format, doc_type, doc_number, control_ref, headers_json,
                 metadata_json, created_at, updated_at)
             SELECT 'cm' || i, 'AS2',
                 CASE i WHEN 1 THEN 'INBOUND' ELSE 'OUTBOUND' END,
                 CASE i WHEN 1 THEN 'RECEIVED' WHEN 2 THEN 'DUPLICATE' ELSE 'DELIVERED' END,
                 '', '', '', '', '', '', 0, '', '', '', '', '', '{}', '{}',
                 '2026-01-03T00:00:00+00:00', '2026-01-03T00:00:00+00:00'
             FROM n;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 505)
             INSERT INTO deliveries (id, message_uuid, message_id, protocol, filename, doc_type, doc_number, channel, target,
                 status, headers_json, payload_preview, delivered_at)
             SELECT 'cd' || i, '', '', 'AS2', '', '', '', 'WEBHOOK_SINK', '', 'DELIVERED', '{}', '', '2026-01-03T00:00:00+00:00'
             FROM n;
             COMMIT;",
        ).unwrap();
        sides[1].execute_batch(
            "BEGIN;
             DELETE FROM messages;
             INSERT INTO messages (id, protocol, direction, status, partner_name, message_id, sender_id, receiver_id, filename,
                 content_type, payload_size, payload_sha256, doc_format, doc_type, doc_number, control_ref, headers_json,
                 metadata_json, created_at, updated_at)
             VALUES ('pm1', 'AS2', 'INBOUND', 'RECEIVED', '', '', '', '', '', '', 0, '', '', '', '', '', '{}', '{}',
                 '2026-01-03T00:00:00+00:00', '2026-01-03T00:00:00+00:00');
             COMMIT;",
        ).unwrap();
        for (lim, expected) in [(-1, 1), (0, 1), (1, 1), (500, 500), (1000, 1000), (2000, 1000)] {
            assert_eq!(sbx.customer.db.recent_message_states(lim).unwrap().len(), expected);
        }
        for (lim, expected) in [(-1, 1), (0, 1), (1, 1), (200, 200), (500, 500), (2000, 500)] {
            assert_eq!(sbx.customer.db.recent_delivery_states(lim).unwrap().len(), expected);
        }
        // Make unread non-state columns non-integer so full-row reads fail while projected queries succeed.
        sides[0].execute_batch("UPDATE messages SET payload_size = 'not-an-int'; UPDATE deliveries SET hmac_verified = 'not-an-int';").unwrap();
        sides[1].execute_batch("UPDATE messages SET payload_size = 'not-an-int';").unwrap();
        assert!(sbx.customer.db.list_messages(&MessageFilter { limit: Some(500), ..Default::default() }).is_err());
        assert!(sbx.partner.db.list_messages(&MessageFilter { limit: Some(500), ..Default::default() }).is_err());
        assert!(sbx.customer.db.list_deliveries(200).is_err());
        let summary = sbx.summary();
        assert_eq!(summary.customer_messages, 500);
        assert_eq!(summary.partner_messages, 1);
        assert_eq!(summary.deliveries, 200);
        assert_eq!(summary.readiness_passed, 3);
        assert_eq!(sbx.readiness_checks().iter().filter(|c| c.passed).count(), 3);

        manager.shutdown_all();
        let _ = fs::remove_dir_all(&dir);
    }

    fn all_files(dir: &Path) -> Vec<u8> {
        let mut all = Vec::new();
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            all.extend(if path.is_dir() { all_files(&path) } else { fs::read(path).unwrap() });
        }
        all
    }

    #[tokio::test]
    async fn sandbox_secrets_are_encrypted_also_those_from_before() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("ng-sandbox-secrets-{}", Uuid::new_v4()));
        let key = |c: &str| Some(SecretCipher::from_raw_key(&c.repeat(64)).unwrap());
        let manager = |cipher| SandboxManager::new(&dir, "127.0.0.1:1", "127.0.0.1:2", LogHub::new(dir.join("logs")).unwrap(), cipher).unwrap();
        let req = |name: &str| CreateSandboxReq {
            customer_name: name.into(),
            slug: None,
            webhook_url: Some(format!("https://hooks.example.com/{name}-hook-secret")),
            auto_contrl: None,
        };
        let secrets = |sbx: &SandboxInstance| {
            let meta = sbx.snapshot_meta();
            let mut all = vec![meta.api_token, meta.webhook_secret, meta.webhook_url];
            for side in [&sbx.customer, &sbx.partner] {
                // Any line of a key will do, they are stored with other line breaks in JSON.
                all.extend(side.db.list_certificates().unwrap().iter().filter_map(|c| c.pem_key.as_ref()).map(|k| k.lines().nth(1).unwrap().to_string()));
            }
            assert!(all.len() >= 8, "{}", all.len());
            all
        };
        let readable = |secrets: &[String]| {
            let files = all_files(&dir);
            secrets.iter().filter(|s| files.windows(s.len()).any(|w| w == s.as_bytes())).count()
        };

        // Made by a version, or with settings, that did not encrypt.
        let plain = manager(None);
        let old = secrets(&*plain.create(req("old")).await.unwrap());
        assert_eq!(readable(&old), old.len());
        plain.shutdown_all();
        drop(plain);

        let sealed = manager(key("a"));
        assert_eq!(sealed.load_existing().await.unwrap(), 1);
        assert_eq!(secrets(&sealed.get("old").unwrap()), old, "nothing changed for its user");
        let new = secrets(&*sealed.create(req("new")).await.unwrap());
        sealed.update_config("new", UpdateSandboxConfigReq { webhook_url: None, auto_contrl: Some(false), fault_profile: None }).unwrap();
        assert_eq!((readable(&old), readable(&new)), (0, 0));
        sealed.shutdown_all();
        drop(sealed);

        // Without the right key nothing loads, and nothing is overwritten.
        let before = fs::read(dir.join("sandboxes/old/sandbox.json")).unwrap();
        for cipher in [None, key("b")] {
            let wrong = manager(cipher);
            assert_eq!(wrong.load_existing().await.unwrap(), 0);
            assert!(wrong.main_logs.recent(None, None, None, 10).iter().any(|l| l.message.contains("could not be loaded")));
            assert!(wrong.create(req("old")).await.is_err());
            assert_eq!(wrong.problems().len(), 2, "{:?}", wrong.problems());
        }
        assert_eq!(fs::read(dir.join("sandboxes/old/sandbox.json")).unwrap(), before);
        assert!(verify_files(&dir, key("b").as_ref()).is_err());
        assert_eq!(verify_files(&dir, key("a").as_ref()).unwrap(), 2);
        let again = manager(key("a"));
        assert_eq!(again.load_existing().await.unwrap(), 2);
        assert_eq!(secrets(&again.get("new").unwrap()), new);

        assert!(again.problems().is_empty());
        for missing in ["sandbox.json", "customer/nordgrid.sqlite"] {
            let (file, aside) = (dir.join("sandboxes/old").join(missing), dir.join("aside"));
            fs::rename(&file, &aside).unwrap();
            let partial = manager(key("a"));
            assert_eq!(partial.load_existing().await.unwrap(), 1);
            assert_eq!(partial.problems().len(), 1);
            assert!(verify_files(&dir, key("a").as_ref()).is_err() && !file.exists(), "{missing}");
            fs::rename(&aside, &file).unwrap();
        }

        let shown = again.get("new").unwrap().detail_json_without_secrets().to_string();
        assert!(new.iter().all(|s| !shown.contains(s.as_str())) && !shown.contains("NGRDTST"));
        fs::remove_dir_all(dir).unwrap();
    }
}
