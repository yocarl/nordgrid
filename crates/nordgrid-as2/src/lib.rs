use anyhow::{Context, Result, anyhow, bail};
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use chrono::Utc;
use nordgrid_core::db::{CertificateUnreadable, Database};
use nordgrid_core::edi::{generate_edifact_contrl, summarize};
use nordgrid_core::ip_filter::ip_matches_allowlist;
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::{
    Direction, FaultProfile, InboundHook, MessageRecord, MessageStatus, PartnerConnection,
    PendingJobSpec, Protocol, endpoint_for_logs,
};
use nordgrid_core::offload::{large_document, off_workers};
use nordgrid_core::vault::{WormVault, sha256_hex};
use nordgrid_crypto::smime::{
    cms_compress_zlib, cms_decompress_zlib, cms_decrypt_rsa, cms_encrypt_rsa,
    cms_sign_detached_with_alg, cms_verify_detached, compute_mic, is_cms_compressed_data,
    is_cms_enveloped_data,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use uuid::Uuid;

/// Maximum outbound MDN HTTP response body size (4 MiB) to prevent memory exhaustion from malicious peers.
const MAX_MDN_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
pub struct As2Engine {
    pub db: Database,
    pub vault: WormVault,
    pub logs: LogHub,
    pub http_client: reqwest::Client,
    /// When true, strictly enforces asymmetric key & partner direction separation (no single-box loopback fallback).
    pub strict_asymmetric: bool,
    /// When true, persists outbound Async MDN callbacks into the SQLite `outbound_jobs` retry queue instead of fire-and-forget.
    pub durable_async_mdn: bool,
    /// Optional fault-injection profile (used by sandbox Virtual Counterparty).
    pub faults: Arc<RwLock<FaultProfile>>,
    /// Optional fallback local cert alias used when `faults.as2_use_fallback_cert` is enabled.
    pub fallback_sign_alias: Option<String>,
    /// Optional callback fired after an inbound AS2 message is verified and WORM-committed.
    pub inbound_hook: Option<InboundHook>,
    /// When true, commits inbound `messages`, Async MDN dispatch jobs, and Corner-4 jobs in one atomic SQLite transaction.
    pub transactional_corner4: bool,
}

impl As2Engine {
    pub fn new(db: Database, vault: WormVault, logs: LogHub) -> Result<Self> {
        let http_client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(15))
            .timeout(std::time::Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none()) // Prevent credential leakage on redirects (fixes OpenAS2 HTTPUtil bug!)
            .build()?;
        Ok(Self {
            db,
            vault,
            logs,
            http_client,
            strict_asymmetric: false,
            durable_async_mdn: false,
            faults: Arc::new(RwLock::new(FaultProfile::default())),
            fallback_sign_alias: None,
            inbound_hook: None,
            transactional_corner4: false,
        })
    }

    pub fn with_strict_asymmetric(mut self, strict: bool) -> Self {
        self.strict_asymmetric = strict;
        self
    }

    pub fn with_durable_async_mdn(mut self, enabled: bool) -> Self {
        self.durable_async_mdn = enabled;
        self
    }

    pub fn with_transactional_corner4(mut self, enabled: bool) -> Self {
        self.transactional_corner4 = enabled;
        self
    }

    pub fn with_faults(mut self, faults: Arc<RwLock<FaultProfile>>) -> Self {
        self.faults = faults;
        self
    }

    pub fn with_fallback_sign_alias(mut self, alias: impl Into<String>) -> Self {
        self.fallback_sign_alias = Some(alias.into());
        self
    }

    pub fn with_inbound_hook(mut self, hook: InboundHook) -> Self {
        self.inbound_hook = Some(hook);
        self
    }

    /// Outbound AS2 1.2 transmission: optional ZLIB -> RFC 5652 CMS Sign -> CMS Encrypt -> HTTP POST -> Verify Signed MDN.
    pub async fn send_message(
        &self,
        conn: &PartnerConnection,
        filename: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<MessageRecord> {
        self.send_message_with_id(conn, filename, content_type, payload, None)
            .await
    }

    /// Outbound AS2 1.2 transmission with optional explicit RFC Message-ID (used for duplicate replay tests).
    pub async fn send_message_with_id(
        &self,
        conn: &PartnerConnection,
        filename: &str,
        content_type: &str,
        payload: &[u8],
        override_message_id: Option<&str>,
    ) -> Result<MessageRecord> {
        let env_id = Uuid::now_v7().to_string();
        let message_id = override_message_id
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("<{}@nordgrid.local>", env_id));
        let now = Utc::now();

        self.logs.info(
            "AS2",
            "nordgrid_as2::sender",
            Some(&message_id),
            format!("Starting AS2 outbound send to '{}' ({}) [{} bytes]", conn.name, endpoint_for_logs(&conn.endpoint_url), payload.len()),
        );

        let turn = large_document(payload.len()).await;
        let parsed = summarize(payload, content_type);
        let payload_sha = sha256_hex(payload);

        // 1. Build inner MIME entity (Canonical CRLF headers + base64 76-char payload so raw & canonical digests match)
        let safe_filename = sanitize_header_token(filename);
        let mut inner_mime = format!(
            "Content-Type: {}\r\nContent-Disposition: attachment; filename=\"{}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n",
            sanitize_header_token(content_type),
            safe_filename
        )
        .into_bytes();
        inner_mime.extend_from_slice(encode_base64_mime(payload).as_bytes());

        // Optional RFC 5402 / RFC 3274 CMS CompressedData (compress-before-sign)
        let (body_for_sign, body_ct, was_compressed) = if conn.compress {
            let compressed_cms = cms_compress_zlib(&inner_mime).context("RFC 5402 CMS ZLIB compress failed")?;
            let ct = "application/pkcs7-mime; smime-type=compressed-data; name=\"smime.p7z\"".to_string();
            let mut comp_mime = format!(
                "Content-Type: {}\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7z\"\r\n\r\n",
                ct
            )
            .into_bytes();
            comp_mime.extend_from_slice(encode_base64_mime(&compressed_cms).as_bytes());
            (comp_mime, ct, true)
        } else {
            (inner_mime, sanitize_header_token(content_type), false)
        };

        // 2. Determine signing/encryption flags and compute RFC 4130 / RFC 5402 MIC over exact matching entity
        let want_sign = conn.require_signed || !conn.sign_alg.eq_ignore_ascii_case("none");
        let want_encrypt = !conn.encrypt_alg.eq_ignore_ascii_case("none");
        if conn.mdn_mode == "async" && conn.async_mdn_url.as_deref().map_or(true, |u| u.trim().is_empty()) {
            bail!("AS2 connection '{}' has mdn_mode='async' but no async_mdn_url configured", conn.name);
        }

        // 3. Sign (multipart/signed with genuine RFC 5652 CMS SignedData matching conn.sign_alg)
        let (_, mic_alg_norm) = compute_mic(&body_for_sign, &conn.sign_alg);
        let (signed_mime, outer_ct_before_enc, was_signed) = if want_sign {
            let local_alias = conn.local_cert_alias.as_deref().unwrap_or("nordgrid-local");
            let local_cert = self
                .db
                .get_certificate_by_alias(local_alias)?
                .ok_or_else(|| anyhow!("local signing cert '{}' not found", local_alias))?;
            let local_key = local_cert
                .pem_key
                .as_deref()
                .ok_or_else(|| anyhow!("local cert '{}' has no private key", local_alias))?;
            let sig_der = cms_sign_detached_with_alg(&body_for_sign, &local_cert.pem_cert, local_key, &mic_alg_norm)
                .context("CMS detached sign failed")?;
            let boundary = format!("----=_NordgridPart_{}", &env_id[..12]);
            let mut mp = Vec::new();
            mp.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
            mp.extend_from_slice(&body_for_sign);
            mp.extend_from_slice(format!(
                "\r\n--{}\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n",
                boundary
            ).as_bytes());
            mp.extend_from_slice(encode_base64_mime(&sig_der).as_bytes());
            mp.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
            let ct = format!(
                "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg={}; boundary=\"{}\"",
                mic_alg_norm, boundary
            );
            (mp, ct, true)
        } else {
            // Strip MIME headers when sending unsigned & unencrypted so headers aren't duplicated in HTTP body
            let (_, raw_body) = split_mime_headers_and_body(&body_for_sign);
            (raw_body, body_ct, false)
        };

        // Compute RFC 4130 / RFC 5402 MIC over exact entity the receiver verifies:
        // - Signed (or Encrypted+Unsigned): full MIME entity (`body_for_sign`)
        // - Unsigned & Unencrypted: raw HTTP body (`signed_mime`)
        let mic_source: &[u8] = if was_signed || want_encrypt {
            &body_for_sign
        } else {
            &signed_mime
        };
        let (mic_b64, mic_alg) = compute_mic(mic_source, &conn.sign_alg);
        let mic_formatted = format!("{}, {}", mic_b64, mic_alg);

        // 4. Encrypt (RFC 5652 CMS EnvelopedData with partner public cert)
        let (wire_body, wire_ct, was_encrypted, cipher_used) = if want_encrypt {
            let partner_alias = conn.partner_cert_alias.as_deref().unwrap_or("demo-partner");
            let partner_cert = self
                .db
                .get_certificate_by_alias(partner_alias)?
                .ok_or_else(|| anyhow!("partner encryption cert '{}' not found", partner_alias))?;

            let to_encrypt = if was_signed {
                let mut v = format!("Content-Type: {}\r\n\r\n", outer_ct_before_enc).into_bytes();
                v.extend_from_slice(&signed_mime);
                v
            } else {
                body_for_sign.clone()
            };

            let (env_der, alg_norm) = cms_encrypt_rsa(&to_encrypt, &partner_cert.pem_cert, &conn.encrypt_alg)
                .context("CMS RSA encrypt failed")?;
            (
                env_der,
                "application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"".to_string(),
                true,
                Some(alg_norm),
            )
        } else {
            (signed_mime, outer_ct_before_enc, false, None)
        };

        // 5. Persist initial WORM capsule + DB row BEFORE sending
        let (vault_dir, _) = self.vault.store_capsule(
            &env_id,
            "AS2",
            "OUTBOUND",
            &message_id,
            Some(&wire_body),
            payload,
            None,
        )?;

        let mut req_headers = BTreeMap::new();
        req_headers.insert("AS2-Version".into(), "1.2".into());
        req_headers.insert("AS2-From".into(), format_as2_id(&conn.local_id));
        req_headers.insert("AS2-To".into(), format_as2_id(&conn.remote_id));
        req_headers.insert("Message-ID".into(), message_id.clone());
        req_headers.insert("Date".into(), now.to_rfc2822());
        req_headers.insert("Subject".into(), format!("NORDGRID {} {}", parsed.doc_type, parsed.doc_number));
        req_headers.insert("Content-Type".into(), wire_ct.clone());
        if was_encrypted {
            req_headers.insert("Content-Transfer-Encoding".into(), "binary".into());
        } else if !was_signed {
            req_headers.insert("Content-Transfer-Encoding".into(), "base64".into());
            req_headers.insert(
                "Content-Disposition".into(),
                format!("attachment; filename=\"{}\"", if was_compressed { "smime.p7z" } else { &safe_filename }),
            );
        }
        req_headers.insert("MIME-Version".into(), "1.0".into());

        if conn.mdn_mode != "none" {
            req_headers.insert("Disposition-Notification-To".into(), format!("as2@{}", conn.local_id.to_lowercase()));
            if conn.mdn_signed {
                req_headers.insert(
                    "Disposition-Notification-Options".into(),
                    format!("signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, {}", mic_alg),
                );
            }
            if conn.mdn_mode == "async" {
                if let Some(ref url) = conn.async_mdn_url {
                    req_headers.insert("Receipt-Delivery-Option".into(), url.clone());
                }
            }
        }

        let record = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::As2,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: message_id.clone(),
            sender_id: conn.local_id.clone(),
            receiver_id: conn.remote_id.clone(),
            filename: safe_filename.clone(),
            content_type: content_type.to_string(),
            payload_size: payload.len() as i64,
            payload_sha256: payload_sha,
            doc_format: parsed.doc_format.clone(),
            doc_type: parsed.doc_type.clone(),
            doc_number: parsed.doc_number.clone(),
            control_ref: parsed.control_ref.clone(),
            mic_computed: Some(mic_formatted.clone()),
            mic_received: None,
            cipher_used: cipher_used.clone(),
            digest_used: Some(mic_alg.clone()),
            signed: was_signed,
            encrypted: was_encrypted,
            compressed: was_compressed,
            receipt_type: Some(if conn.mdn_mode == "async" { "MDN-ASYNC" } else if conn.mdn_mode == "none" { "NONE" } else { "MDN-SYNC" }.into()),
            receipt_status: Some("AWAITING".into()),
            vault_dir: Some(vault_dir.clone()),
            error_message: None,
            headers: req_headers.clone(),
            metadata: serde_json::json!({
                "summary_fields": parsed.summary_fields,
                "line_count": parsed.line_count,
                "endpoint": endpoint_for_logs(&conn.endpoint_url),
                "wire_sha256": sha256_hex(&wire_body),
            }),
            created_at: now,
            updated_at: now,
        };

        self.db.save_message(&record, "SECURED", format!("Signed={} Encrypted={} ({}) Compressed={} MIC={}", was_signed, was_encrypted, cipher_used.as_deref().unwrap_or("none"), was_compressed, mic_formatted))?;
        drop(turn);

        self.transmit_outbound_wire(conn, record, req_headers, wire_body)
            .await
    }

    /// RFC 4130 §5.5 compliant transport retry: retransmits the EXACT original vaulted `raw_wire.bin`
    /// bytes and original HTTP headers (`Message-ID`, `Date`, `Content-Type`, MIME envelope) unchanged!
    pub async fn retry_outbound_from_vault(
        &self,
        conn: &PartnerConnection,
        orig: &MessageRecord,
    ) -> Result<MessageRecord> {
        let Some(ref orig_vdir) = orig.vault_dir else {
            return Err(anyhow!("original AS2 message {} has no document vault directory", orig.id));
        };
        let (payload, wire_body, manifest) = self
            .vault
            .read_verified_wire_evidence(orig_vdir).await
            .with_context(|| format!("AS2 exact-wire retry aborted (fail-closed) for '{}'", orig.id))?;
        if manifest.payload_sha256 != orig.payload_sha256 {
            bail!(
                "AS2 exact-wire retry aborted (fail-closed): vault evidence integrity failure — payload hash mismatch on '{}'",
                orig.id
            );
        }
        if manifest.message_id != orig.message_id {
            bail!(
                "AS2 exact-wire retry aborted (fail-closed): vault evidence integrity failure — manifest Message-ID mismatch on '{}'",
                orig.id
            );
        }
        if let Some(expected_wire_sha) = orig.metadata.get("wire_sha256").and_then(|v| v.as_str()) {
            if manifest.raw_wire_sha256.as_deref() != Some(expected_wire_sha) {
                bail!(
                    "AS2 exact-wire retry aborted (fail-closed): vault evidence integrity failure — wire_sha256 mismatch on '{}'",
                    orig.id
                );
            }
        }
        for required_hdr in ["Content-Type", "Message-ID", "Date", "AS2-From", "AS2-To"] {
            if orig
                .headers
                .get(required_hdr)
                .map_or(true, |v| v.trim().is_empty())
            {
                bail!(
                    "AS2 exact-wire retry aborted (fail-closed): missing original RFC 4130 wire header '{}' on '{}'",
                    required_hdr,
                    orig.id
                );
            }
        }
        if orig.headers.get("Message-ID").map(String::as_str) != Some(orig.message_id.as_str()) {
            bail!(
                "AS2 exact-wire retry aborted (fail-closed): stored Message-ID header mismatch on '{}'",
                orig.id
            );
        }

        // Preserve the original envelope's MDN & signed-receipt requirements during replay so
        // mutating `conn.mdn_mode` / `conn.mdn_signed` after a transient failure can NEVER downgrade
        // or falsely acknowledge a replay whose headers still request a signed MDN!
        let has_dnt = orig
            .headers
            .get("Disposition-Notification-To")
            .map_or(false, |v| !v.trim().is_empty());
        let has_rdo = orig
            .headers
            .get("Receipt-Delivery-Option")
            .map_or(false, |v| !v.trim().is_empty());
        let orig_mdn_mode = if has_dnt {
            if has_rdo || orig.receipt_type.as_deref() == Some("MDN-ASYNC") {
                "async"
            } else {
                "sync"
            }
        } else {
            match orig.receipt_type.as_deref() {
                Some("MDN-ASYNC") => "async",
                Some("MDN-SYNC") => "sync",
                Some("NONE") => "none",
                _ => "sync",
            }
        };
        let orig_mdn_signed = orig
            .headers
            .get("Disposition-Notification-Options")
            .map_or(false, |v| v.to_ascii_lowercase().contains("signed-receipt-protocol"));
        let mut effective_conn = conn.clone();
        effective_conn.mdn_mode = orig_mdn_mode.to_string();
        effective_conn.mdn_signed = orig_mdn_signed;

        let env_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let (vault_dir, _) = self.vault.store_capsule(
            &env_id,
            "AS2",
            "OUTBOUND",
            &orig.message_id,
            Some(&wire_body),
            &payload,
            None,
        )?;

        let req_headers = orig.headers.clone();
        let record = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::As2,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: orig.message_id.clone(),
            sender_id: orig.sender_id.clone(),
            receiver_id: orig.receiver_id.clone(),
            filename: orig.filename.clone(),
            content_type: orig.content_type.clone(),
            payload_size: orig.payload_size,
            payload_sha256: orig.payload_sha256.clone(),
            doc_format: orig.doc_format.clone(),
            doc_type: orig.doc_type.clone(),
            doc_number: orig.doc_number.clone(),
            control_ref: orig.control_ref.clone(),
            mic_computed: orig.mic_computed.clone(),
            mic_received: None,
            cipher_used: orig.cipher_used.clone(),
            digest_used: orig.digest_used.clone(),
            signed: orig.signed,
            encrypted: orig.encrypted,
            compressed: orig.compressed,
            receipt_type: Some(
                if orig_mdn_mode == "async" {
                    "MDN-ASYNC"
                } else if orig_mdn_mode == "none" {
                    "NONE"
                } else {
                    "MDN-SYNC"
                }
                .into(),
            ),
            receipt_status: Some("AWAITING".into()),
            vault_dir: Some(vault_dir),
            error_message: None,
            headers: req_headers.clone(),
            metadata: orig.metadata.clone(),
            created_at: now,
            updated_at: now,
        };
        self.db.save_message(
            &record,
            "RETRY_EXACT_WIRE",
            format!("RFC 4130 §5.5 exact wire replay of {} ({} bytes, unchanged Message-ID & Date)", orig.id, wire_body.len()),
        )?;

        self.transmit_outbound_wire(&effective_conn, record, req_headers, wire_body)
            .await
    }

    async fn transmit_outbound_wire(
        &self,
        conn: &PartnerConnection,
        mut record: MessageRecord,
        req_headers: BTreeMap<String, String>,
        wire_body: Vec<u8>,
    ) -> Result<MessageRecord> {
        let env_id = record.id.clone();
        let message_id = record.message_id.clone();

        // 6. Execute HTTP POST
        let mut req = self.http_client.post(&conn.endpoint_url).body(wire_body);
        for (k, v) in &req_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let (Some(u), Some(p)) = (&conn.http_auth_user, &conn.http_auth_pass) {
            if !u.is_empty() {
                req = req.basic_auth(u, Some(p));
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let e = e.without_url();
                // Guard against Async MDN (positive OR negative) arriving before HTTP error is observed
                if conn.mdn_mode == "async" {
                    if let Ok(Some(fresh)) = self.db.get_message(&env_id) {
                        if fresh.status == MessageStatus::Delivered
                            || fresh.receipt_status.as_deref() == Some("ASYNC_MDN_REJECTED")
                        {
                            return Ok(fresh);
                        }
                    }
                }
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("TRANSPORT_ERROR".into());
                record.error_message = Some(format!("HTTP transport failed: {}", e));
                record.updated_at = Utc::now();
                self.db.save_message(&record, "FAILED", format!("HTTP send error: {}", e))?;
                self.logs.error("AS2", "nordgrid_as2::sender", Some(&message_id), format!("HTTP POST failed: {}", e));
                return Ok(record);
            }
        };

        let status = resp.status();
        let resp_ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if resp.content_length().map_or(false, |cl| cl > MAX_MDN_RESPONSE_BYTES as u64) {
            record.status = MessageStatus::Failed;
            record.receipt_status = Some("MDN_TOO_LARGE".into());
            record.error_message = Some(format!("Partner MDN response exceeds {} byte limit", MAX_MDN_RESPONSE_BYTES));
            record.updated_at = Utc::now();
            self.db.save_message(&record, "FAILED", "Partner MDN exceeded size limit")?;
            return Ok(record);
        }
        let mut resp_bytes = Vec::new();
        let mut resp_mut = resp;
        loop {
            match resp_mut.chunk().await {
                Ok(Some(chunk)) => {
                    if resp_bytes.len() + chunk.len() > MAX_MDN_RESPONSE_BYTES {
                        record.status = MessageStatus::Failed;
                        record.receipt_status = Some("MDN_TOO_LARGE".into());
                        record.error_message = Some(format!("Partner MDN response exceeded {} byte limit", MAX_MDN_RESPONSE_BYTES));
                        record.updated_at = Utc::now();
                        self.db.save_message(&record, "FAILED", "Partner MDN exceeded size limit")?;
                        return Ok(record);
                    }
                    resp_bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    if conn.mdn_mode == "async" {
                        if let Ok(Some(fresh)) = self.db.get_message(&env_id) {
                            if fresh.status == MessageStatus::Delivered
                                || fresh.receipt_status.as_deref() == Some("ASYNC_MDN_REJECTED")
                            {
                                return Ok(fresh);
                            }
                        }
                    }
                    record.status = MessageStatus::Failed;
                    record.receipt_status = Some("TRANSPORT_ERROR".into());
                    record.error_message = Some(format!("Failed reading partner HTTP response: {}", e));
                    record.updated_at = Utc::now();
                    self.db.save_message(&record, "FAILED", format!("Response read error: {}", e))?;
                    return Ok(record);
                }
            }
        }

        if !status.is_success() {
            if conn.mdn_mode == "async" {
                if let Ok(Some(fresh)) = self.db.get_message(&env_id) {
                    if fresh.status == MessageStatus::Delivered
                        || fresh.receipt_status.as_deref() == Some("ASYNC_MDN_REJECTED")
                    {
                        return Ok(fresh);
                    }
                }
            }
            record.status = MessageStatus::Failed;
            record.receipt_status = Some(format!("HTTP_{}", status.as_u16()));
            record.error_message = Some(format!("Partner returned HTTP {}: {}", status, String::from_utf8_lossy(&resp_bytes)));
            record.updated_at = Utc::now();
            self.db.save_message(&record, "FAILED", format!("HTTP {}", status))?;
            self.logs.error("AS2", "nordgrid_as2::sender", Some(&message_id), format!("Partner HTTP error {}", status));
            return Ok(record);
        }

        if conn.mdn_mode == "none" {
            record.status = MessageStatus::Delivered;
            record.receipt_status = Some("NO_MDN_REQUESTED".into());
            record.updated_at = Utc::now();
            self.db.save_message(&record, "DELIVERED", "HTTP 200 OK (No MDN configured)")?;
            return Ok(record);
        }

        if conn.mdn_mode == "async" {
            // Conditional transition PENDING -> SENT prevents clobbering a fast partner's already-verified Async MDN
            let transitioned = self.db.mark_outbound_sent_if_pending(&env_id, "AWAITING_ASYNC_MDN", "HTTP 200 OK — awaiting signed Async MDN")?;
            if transitioned {
                record.status = MessageStatus::Sent;
                record.receipt_status = Some("AWAITING_ASYNC_MDN".into());
                record.updated_at = Utc::now();
            } else if let Ok(Some(fresh)) = self.db.get_message(&env_id) {
                record = fresh;
            }
            return Ok(record);
        }

        // 7. Strictly verify Sync MDN (fixing OpenAS2's unsigned downgrade & ignored missing-MIC bugs!)
        match self.verify_and_store_mdn(conn, &mut record, &resp_ct, &resp_bytes).await {
            Ok(_) => {
                self.logs.info(
                    "AS2",
                    "nordgrid_as2::sender",
                    Some(&message_id),
                    format!("AS2 DELIVERED to '{}' — Signed MDN & MIC verified!", conn.name),
                );
            }
            Err(MdnVerifyError::StorageFailed(e)) => {
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("TRANSPORT_ERROR".into());
                record.error_message = Some(format!("MDN receipt storage failed (retryable): {:#}", e));
                record.updated_at = Utc::now();
                let _ = self.db.save_message(&record, "MDN_STORAGE_FAILED", format!("{:#}", e));
                self.logs.error("AS2", "nordgrid_as2::sender", Some(&message_id), format!("MDN receipt persistence failed: {:#}", e));
            }
            Err(MdnVerifyError::PartnerRejected(e)) => {
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("MDN_VERIFY_FAILED".into());
                record.error_message = Some(e.to_string());
                record.updated_at = Utc::now();
                if let Err(db_err) = self.db.save_message(&record, "MDN_FAILED", e.to_string()) {
                    record.receipt_status = Some("TRANSPORT_ERROR".into());
                    record.error_message = Some(format!("Failed persisting negative MDN rejection (retryable): {}", db_err));
                    self.logs.error("AS2", "nordgrid_as2::sender", Some(&message_id), format!("Negative MDN DB persist failed: {}", db_err));
                } else {
                    self.logs.error("AS2", "nordgrid_as2::sender", Some(&message_id), format!("Partner rejected message via signed MDN: {}", e));
                }
            }
            Err(e) => {
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("MDN_VERIFY_FAILED".into());
                record.error_message = Some(e.to_string());
                record.updated_at = Utc::now();
                let _ = self.db.save_message(&record, "MDN_FAILED", e.to_string());
                self.logs.error("AS2", "nordgrid_as2::sender", Some(&message_id), format!("MDN verification failed: {}", e));
            }
        }

        Ok(record)
    }

    async fn verify_and_store_mdn(
        &self,
        conn: &PartnerConnection,
        record: &mut MessageRecord,
        resp_ct: &str,
        mdn_bytes: &[u8],
    ) -> std::result::Result<(), MdnVerifyError> {
        if mdn_bytes.is_empty() {
            return Err(MdnVerifyError::AuthFailed(anyhow!("partner returned empty body when MDN was required")));
        }

        // 1. Cryptographically verify signature FIRST (before touching document vault or DB!)
        let report_body = if resp_ct.to_lowercase().contains("multipart/signed") {
            let boundary = extract_boundary(resp_ct)
                .ok_or_else(|| MdnVerifyError::AuthFailed(anyhow!("signed MDN missing boundary")))?;
            let (signed_part, sig_der) = split_multipart_signed(mdn_bytes, &boundary)
                .map_err(MdnVerifyError::AuthFailed)?;
            let partner_alias = conn.partner_cert_alias.as_deref().unwrap_or("demo-partner");
            let partner_cert = self
                .db
                .get_certificate_by_alias(partner_alias)
                .map_err(MdnVerifyError::StorageFailed)?
                .ok_or_else(|| MdnVerifyError::AuthFailed(anyhow!("partner cert '{}' not found for MDN verification", partner_alias)))?;

            if let Err(primary_err) = cms_verify_detached(&signed_part, &sig_der, &partner_cert.pem_cert) {
                if let Some(ref fb_alias) = conn.partner_fallback_cert_alias {
                    let fb_cert = self
                        .db
                        .get_certificate_by_alias(fb_alias)
                        .map_err(MdnVerifyError::StorageFailed)?
                        .ok_or_else(|| MdnVerifyError::AuthFailed(primary_err))?;
                    cms_verify_detached(&signed_part, &sig_der, &fb_cert.pem_cert)
                        .context("MDN signature failed against both primary and fallback cert")
                        .map_err(MdnVerifyError::AuthFailed)?;
                } else {
                    return Err(MdnVerifyError::AuthFailed(primary_err));
                }
            }
            signed_part
        } else if conn.mdn_signed {
            return Err(MdnVerifyError::AuthFailed(anyhow!(
                "SECURITY VIOLATION: partner returned unsigned MDN when signed-receipt-protocol=required"
            )));
        } else {
            mdn_bytes.to_vec()
        };

        // 2. Parse fields exclusively from the machine-readable `message/disposition-notification` sub-part
        let report_str = String::from_utf8_lossy(&report_body);
        let notif_part = extract_mdn_notification_part(&report_str);

        let orig_id = extract_mdn_field(&notif_part, "Original-Message-ID")
            .ok_or_else(|| MdnVerifyError::AuthFailed(anyhow!("MDN missing mandatory Original-Message-ID")))?;
        if orig_id.trim() != record.message_id.trim() {
            return Err(MdnVerifyError::AuthFailed(anyhow!(
                "MDN Original-Message-ID mismatch: expected={} received={}",
                record.message_id,
                orig_id
            )));
        }

        let disposition = extract_mdn_field(&notif_part, "Disposition")
            .ok_or_else(|| MdnVerifyError::AuthFailed(anyhow!("MDN missing mandatory Disposition field")))?;
        let returned_mic = extract_mdn_field(&notif_part, "Received-Content-MIC");

        // 3. Reject negative partner disposition (cryptographically authenticated partner rejection!)
        if !disposition.to_lowercase().contains("processed")
            || disposition.to_lowercase().contains("error")
            || disposition.to_lowercase().contains("failed")
        {
            if let Some(ref vdir) = record.vault_dir {
                self.vault
                    .update_receipt(vdir, mdn_bytes).await
                    .map_err(MdnVerifyError::StorageFailed)?;
            }
            return Err(MdnVerifyError::PartnerRejected(anyhow!(
                "Partner MDN rejected message: Disposition={}",
                disposition
            )));
        }

        // 4. Strict MIC hash AND algorithm check
        let ret_mic = returned_mic
            .ok_or_else(|| MdnVerifyError::AuthFailed(anyhow!("MDN missing mandatory Received-Content-MIC")))?;
        if let Some(ref expected) = record.mic_computed {
            let (exp_hash, exp_alg) = split_mic_pair(expected);
            let (ret_hash, ret_alg) = split_mic_pair(&ret_mic);
            if exp_hash != ret_hash {
                return Err(MdnVerifyError::AuthFailed(anyhow!(
                    "MIC MISMATCH: expected={} received={}",
                    expected,
                    ret_mic
                )));
            }
            if !exp_alg.is_empty() && !ret_alg.is_empty() && exp_alg != ret_alg {
                return Err(MdnVerifyError::AuthFailed(anyhow!(
                    "MIC ALGORITHM MISMATCH: expected={} received={}",
                    expected,
                    ret_mic
                )));
            }
        }

        // 5. Persist verified raw signed MDN to WORM Vault ONLY AFTER full verification succeeded!
        if let Some(ref vdir) = record.vault_dir {
            self.vault
                .update_receipt(vdir, mdn_bytes).await
                .map_err(MdnVerifyError::StorageFailed)?;
        }

        record.mic_received = Some(ret_mic);
        record.status = MessageStatus::Delivered;
        record.receipt_status = Some(format!("VERIFIED ({})", disposition));
        record.error_message = None;
        record.updated_at = Utc::now();
        self.db.save_message(record, "MDN_VERIFIED", format!("Signed MDN verified; Disposition='{}'; MIC matched", disposition))
            .map_err(MdnVerifyError::StorageFailed)?;
        Ok(())
    }

    /// Executes one outbound Async MDN HTTP POST attempt (used by both immediate dispatch and the durable retry worker).
    pub async fn dispatch_async_mdn_once(
        &self,
        rdo_url: &str,
        mdn_ct: &str,
        mdn_from: &str,
        mdn_to: &str,
        mdn_mid: &str,
        orig_mid: &str,
        mdn_bytes: Vec<u8>,
    ) -> Result<()> {
        let resp = self
            .http_client
            .post(rdo_url)
            .header("AS2-Version", "1.2")
            .header("AS2-From", mdn_from)
            .header("AS2-To", mdn_to)
            .header("Message-ID", mdn_mid)
            .header("MIME-Version", "1.0")
            .header("Date", Utc::now().to_rfc2822())
            .header("Content-Type", mdn_ct)
            .body(mdn_bytes)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("Async MDN HTTP POST to {} failed", endpoint_for_logs(rdo_url)))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("Async MDN callback {} returned HTTP {}", endpoint_for_logs(rdo_url), status);
        }
        self.logs.info(
            "AS2",
            "nordgrid_as2::async_mdn",
            Some(orig_mid),
            format!("Async MDN delivered to {} -> HTTP {}", endpoint_for_logs(rdo_url), status),
        );
        Ok(())
    }

    /// Inbound AS2 1.2 HTTP POST receiver.
    pub async fn handle_inbound(&self, headers: HeaderMap, body: Bytes) -> Response {
        self.handle_inbound_with_peer(headers, body, None).await
    }

    /// Inbound AS2 1.2 HTTP POST receiver with optional resolved peer IP (for per-partner IP allowlisting & Basic Auth).
    pub async fn handle_inbound_with_peer(
        &self,
        headers: HeaderMap,
        body: Bytes,
        peer_ip: Option<IpAddr>,
    ) -> Response {
        let env_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let fault = self.faults.read().map(|f| f.clone()).unwrap_or_default();

        if fault.as2_delay_ms > 0 {
            let delay = fault.as2_delay_ms.min(5000);
            self.logs.warn("AS2", "nordgrid_as2::fault", None, format!("FAULT INJECTION: delaying AS2 inbound response by {}ms", delay));
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        if fault.as2_http_500 {
            self.logs.warn("AS2", "nordgrid_as2::fault", None, "FAULT INJECTION: returning simulated HTTP 500 Internal Server Error");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Simulated HTTP 500 fault from Virtual Counterparty").into_response();
        }

        let mut turn = large_document(body.len()).await;
        let as2_from = hdr_as2_id(&headers, "as2-from").unwrap_or_default();
        let as2_to = hdr_as2_id(&headers, "as2-to").unwrap_or_default();
        let message_id = hdr(&headers, "message-id").unwrap_or_default();
        let content_type = hdr(&headers, "content-type").unwrap_or_default();
        let outer_cte = hdr(&headers, "content-transfer-encoding").unwrap_or_default();
        let outer_cd = hdr(&headers, "content-disposition").unwrap_or_default();
        let dno = hdr(&headers, "disposition-notification-options").unwrap_or_default();
        let dnt = hdr(&headers, "disposition-notification-to");
        let async_rdo = hdr(&headers, "receipt-delivery-option");

        if as2_from.is_empty() || as2_to.is_empty() || content_type.is_empty() || message_id.is_empty() {
            self.logs.warn(
                "AS2",
                "nordgrid_as2::receiver",
                if message_id.is_empty() { None } else { Some(&message_id) },
                "Rejected malformed AS2 request missing mandatory RFC 4130 AS2-From/AS2-To/Content-Type/Message-ID header",
            );
            return (StatusCode::BAD_REQUEST, "Missing mandatory RFC 4130 AS2 headers (AS2-From, AS2-To, Content-Type, Message-ID)").into_response();
        }

        self.logs.info(
            "AS2",
            "nordgrid_as2::receiver",
            Some(&message_id),
            format!("Inbound AS2 POST from '{}' -> '{}' ({} bytes)", as2_from, as2_to, body.len()),
        );

        // 1. Lookup partnership (also allow local loopback demo connection)
        let conn = match self.find_inbound_connection(&as2_from, &as2_to) {
            Ok(Some(c)) => c,
            Ok(None) => {
                self.logs.warn("AS2", "nordgrid_as2::receiver", Some(&message_id), format!("No enabled AS2 partnership for {} -> {}", as2_from, as2_to));
                return (StatusCode::FORBIDDEN, format!("Unknown AS2 partnership: {} -> {}", as2_from, as2_to)).into_response();
            }
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
            }
        };

        // 1b. Enforce optional per-partner AS2 IP/CIDR allowlist
        if !conn.as2_allowed_ips.is_empty() {
            let ip_ok = peer_ip.map_or(false, |ip| ip_matches_allowlist(ip, &conn.as2_allowed_ips));
            if !ip_ok {
                self.logs.warn(
                    "AS2",
                    "nordgrid_as2::ip_filter",
                    Some(&message_id),
                    format!(
                        "AS2 IP_BLOCKED for '{}': peer {:?} not in allowed list {:?}",
                        conn.name, peer_ip, conn.as2_allowed_ips
                    ),
                );
                return (StatusCode::FORBIDDEN, "Source IP not permitted for this AS2 partnership").into_response();
            }
        }

        // 1c. Enforce optional per-partner inbound HTTP Basic Auth
        if let Some(ref req_user) = conn.inbound_http_auth_user.as_deref().filter(|s| !s.is_empty()) {
            let req_pass = conn.inbound_http_auth_pass.as_deref().unwrap_or("");
            let authed = verify_basic_auth(&headers, req_user, req_pass);
            if !authed {
                self.logs.warn(
                    "AS2",
                    "nordgrid_as2::auth",
                    Some(&message_id),
                    format!("Inbound AS2 HTTP Basic Auth rejected for '{}'", conn.name),
                );
                let mut resp = (StatusCode::UNAUTHORIZED, "AS2 HTTP Basic Auth required").into_response();
                resp.headers_mut().insert(
                    "www-authenticate",
                    HeaderValue::from_static("Basic realm=\"NORDGRID AS2\""),
                );
                return resp;
            }
        }

        // 2. Atomic Partnership-Scoped Message-ID Replay/Deduplication Check
        // Scoped by `conn.id` so two different partnerships can never collide or leak cached MDNs!
        let dedup_key = format!("{}:{}", conn.id, message_id);
        let incoming_wire_sha = sha256_hex(&body);
        match self.db.claim_message_id(Protocol::As2, &dedup_key, &env_id) {
            Ok(Some(existing_uuid)) => {
                // Check whether the original message row is already committed before logging a duplicate!
                // If not yet committed (concurrent in-flight request or crash before DB write), return
                // 503 Retry-After without inserting a misleading CACHED_SIGNED_MDN_RETURNED audit row.
                let orig = match self.db.get_message(&existing_uuid) {
                    Ok(Some(m)) => m,
                    Ok(None) => {
                        self.logs.warn(
                            "AS2",
                            "nordgrid_as2::receiver",
                            Some(&message_id),
                            format!(
                                "Concurrent in-flight Message-ID '{}' (claim={}); returning 503 Retry-After",
                                message_id, existing_uuid
                            ),
                        );
                        let mut resp = (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "Message-ID currently processing; please retry",
                        )
                            .into_response();
                        resp.headers_mut().insert("retry-after", HeaderValue::from_static("5"));
                        return resp;
                    }
                    Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
                };

                // Bind cached receipt strictly to the same partnership AND original wire content hash!
                if orig.connection_id.as_deref() != Some(conn.id.as_str()) {
                    self.logs.warn(
                        "AS2",
                        "nordgrid_as2::receiver",
                        Some(&message_id),
                        "SECURITY: rejected cross-partnership Message-ID duplicate collision",
                    );
                    return (StatusCode::CONFLICT, "Duplicate Message-ID belongs to a different partnership").into_response();
                }
                let mut orig_wire_sha = orig
                    .metadata
                    .get("raw_wire_sha256")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                if let (None, Some(vdir)) = (&orig_wire_sha, orig.vault_dir.as_deref()) {
                    // It may have to come from storage, and nobody keeps a turn while waiting for that.
                    drop(turn);
                    orig_wire_sha = self.vault.read_file(vdir, "raw_wire.bin").await.ok().flatten().map(|b| sha256_hex(&b));
                    turn = large_document(body.len()).await;
                }
                let exact_wire_match = orig_wire_sha
                    .as_deref()
                    .map_or(false, |expected| expected == incoming_wire_sha);
                if !exact_wire_match {
                    // Partner may have re-encrypted the same document under the same Message-ID on retry:
                    // verify CMS signature & decrypt first, then confirm plaintext SHA-256 matches `orig.payload_sha256`!
                    match self.unwrap_inbound(&conn, &content_type, &outer_cte, &outer_cd, &body, &dno) {
                        Ok(unwrapped_dup) => {
                            let dup_payload_sha = sha256_hex(&unwrapped_dup.payload);
                            if dup_payload_sha != orig.payload_sha256 {
                                self.logs.warn(
                                    "AS2",
                                    "nordgrid_as2::receiver",
                                    Some(&message_id),
                                    format!(
                                        "SECURITY: Message-ID '{}' reused with different payload content (expected payload sha256={}, got={})",
                                        message_id, orig.payload_sha256, dup_payload_sha
                                    ),
                                );
                                return (StatusCode::CONFLICT, "Message-ID already used for different message content").into_response();
                            }
                        }
                        Err(e) if e.is::<CertificateUnreadable>() => return self.try_again(&message_id, e),
                        Err(e) => {
                            self.logs.warn(
                                "AS2",
                                "nordgrid_as2::receiver",
                                Some(&message_id),
                                format!(
                                    "SECURITY: rejected unauthenticated/corrupted duplicate Message-ID '{}': {:#}",
                                    message_id, e
                                ),
                            );
                            return (StatusCode::FORBIDDEN, "Duplicate Message-ID failed cryptographic verification").into_response();
                        }
                    }
                }

                drop(turn);
                let cached_mdn = match &orig.vault_dir {
                    Some(vdir) => self.vault.read_file(vdir, "signed_receipt.bin").await,
                    None => Ok(None),
                };
                let cached_mdn = match cached_mdn {
                    Ok(r) => r,
                    // The receipt exists but its storage does not answer: let the partner ask again.
                    Err(e) if self.vault.has_store() => {
                        self.logs.warn("AS2", "nordgrid_as2::receiver", Some(&message_id), format!("Cannot return the receipt of a repeated message right now: {e:#}"));
                        return (StatusCode::SERVICE_UNAVAILABLE, "Try again later").into_response();
                    }
                    Err(_) => None,
                };
                self.logs.warn(
                    "AS2",
                    "nordgrid_as2::receiver",
                    Some(&message_id),
                    format!(
                        "REPLAY/DUPLICATE Message-ID blocked (already processed as {}); returning {}",
                        existing_uuid,
                        if cached_mdn.is_some() { "cached signed MDN" } else { "200 OK" }
                    ),
                );
                let mut hdr_map = BTreeMap::new();
                for (k, v) in headers.iter() {
                    if !k.as_str().eq_ignore_ascii_case("authorization") {
                        hdr_map.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
                    }
                }
                let dup_rec = MessageRecord {
                    id: env_id.clone(),
                    protocol: Protocol::As2,
                    direction: Direction::Inbound,
                    status: MessageStatus::Duplicate,
                    connection_id: Some(conn.id.clone()),
                    partner_name: conn.name.clone(),
                    message_id: message_id.clone(),
                    sender_id: as2_from.clone(),
                    receiver_id: as2_to.clone(),
                    filename: "duplicate-blocked.bin".into(),
                    content_type: content_type.clone(),
                    payload_size: body.len() as i64,
                    payload_sha256: sha256_hex(&body),
                    doc_format: "DUPLICATE".into(),
                    doc_type: "REPLAY_BLOCKED".into(),
                    doc_number: existing_uuid.chars().take(8).collect(),
                    control_ref: existing_uuid.clone(),
                    mic_computed: None,
                    mic_received: None,
                    cipher_used: None,
                    digest_used: None,
                    signed: false,
                    encrypted: false,
                    compressed: false,
                    receipt_type: Some("MDN-CACHED".into()),
                    receipt_status: Some(
                        if cached_mdn.is_some() {
                            "CACHED_SIGNED_MDN_RETURNED"
                        } else {
                            "DUPLICATE_ACKNOWLEDGED"
                        }
                        .into(),
                    ),
                    vault_dir: None,
                    error_message: Some(format!("Duplicate Message-ID blocked (original={})", existing_uuid)),
                    headers: hdr_map,
                    metadata: serde_json::json!({ "original_envelope_id": existing_uuid }),
                    created_at: now,
                    updated_at: now,
                };
                let _ = self.db.save_message(&dup_rec, "DUPLICATE_BLOCKED", format!("Replay blocked; original message {}", existing_uuid));

                if let Some(mdn_bytes) = cached_mdn {
                    let mdn_ct = orig.metadata.get("mdn_content_type").and_then(|v| v.as_str()).unwrap_or("multipart/report").to_string();
                    let mdn_mid = orig.metadata.get("mdn_message_id").and_then(|v| v.as_str()).unwrap_or(&message_id).to_string();
                    // If the duplicate request asks for an Async MDN (e.g. original Async MDN job dead-lettered),
                    // re-enqueue a durable Async MDN dispatch job for the allowlisted URL instead of returning a sync MDN!
                    if let Some(ref rdo_url) = async_rdo {
                        let allowlisted_partner_url = conn
                            .partner_async_mdn_url
                            .as_deref()
                            .filter(|a| !a.trim().is_empty())
                            .or_else(|| {
                                if conn.mdn_mode != "async" {
                                    conn.async_mdn_url.as_deref().filter(|a| !a.trim().is_empty())
                                } else {
                                    None
                                }
                            });
                        if allowlisted_partner_url.map_or(false, |a| rdo_url == a) && self.durable_async_mdn {
                            if let Err(e) = self.db.enqueue_job(
                                "ASYNC_MDN_DISPATCH",
                                &orig.id,
                                Some(&conn.id),
                                Some(rdo_url),
                                serde_json::json!({
                                    "rdo_url": rdo_url,
                                    "mdn_ct": mdn_ct,
                                    "mdn_from": format_as2_id(&as2_to),
                                    "mdn_to": format_as2_id(&as2_from),
                                    "mdn_mid": mdn_mid,
                                    "orig_mid": message_id,
                                    "vault_dir": orig.vault_dir,
                                }),
                                12,
                                0,
                            ) {
                                return (StatusCode::INTERNAL_SERVER_ERROR, format!("Failed requeuing Async MDN: {}", e)).into_response();
                            }
                            if let Some(ref hook) = self.inbound_hook {
                                hook(dup_rec, Vec::new());
                            }
                            return (StatusCode::OK, "Duplicate Message-ID; cached Async MDN requeued").into_response();
                        }
                    }
                    return build_http_mdn_response(StatusCode::OK, &mdn_ct, &as2_to, &as2_from, &mdn_mid, mdn_bytes);
                }
                return (StatusCode::OK, "Duplicate Message-ID already processed").into_response();
            }
            Ok(None) => {}
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }

        // 3. Decrypt -> Verify Signature -> Compute MIC -> Bounded Decompress
        let result = self.unwrap_inbound(&conn, &content_type, &outer_cte, &outer_cd, &body, &dno);
        let mut hdr_map = BTreeMap::new();
        for (k, v) in headers.iter() {
            if !k.as_str().eq_ignore_ascii_case("authorization") {
                hdr_map.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
            }
        }

        match result {
            Ok(unwrapped) => {
                let parsed = summarize(&unwrapped.payload, &unwrapped.inner_content_type);
                let payload_sha = sha256_hex(&unwrapped.payload);

                // Build & sign RFC 4130 MDN (applying any active sandbox fault toggles)
                let want_signed_mdn = if fault.as2_unsigned_mdn {
                    self.logs.warn("AS2", "nordgrid_as2::fault", Some(&message_id), "FAULT INJECTION: downgrading MDN to UNSIGNED");
                    false
                } else {
                    dno.to_lowercase().contains("pkcs7-signature") || conn.mdn_signed
                };
                let mdn_mic_val = if fault.as2_corrupt_mic {
                    self.logs.warn("AS2", "nordgrid_as2::fault", Some(&message_id), "FAULT INJECTION: corrupting Received-Content-MIC in MDN");
                    "Q09SUlVQVEVEX01JQ19GQVVMVA==, sha-256".to_string()
                } else {
                    unwrapped.mic_formatted.clone()
                };
                let requested_mdn_alg = unwrapped
                    .digest_used
                    .as_deref()
                    .unwrap_or_else(|| negotiate_micalg(&dno));
                let mdn_message_id = format!("<mdn-{}@nordgrid.local>", Uuid::now_v7());
                let (mdn_ct, mdn_bytes) = match self.create_mdn(
                    &conn,
                    &as2_to,
                    &message_id,
                    "automatic-action/MDN-sent-automatically; processed",
                    Some(&mdn_mic_val),
                    want_signed_mdn,
                    requested_mdn_alg,
                    fault.as2_use_fallback_cert,
                ) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = self.db.release_message_id(Protocol::As2, &dedup_key, &env_id);
                        self.logs.error("AS2", "nordgrid_as2::receiver", Some(&message_id), format!("Failed generating signed MDN: {}", e));
                        return (StatusCode::INTERNAL_SERVER_ERROR, format!("MDN signing error: {}", e)).into_response();
                    }
                };

                // Persist WORM Legal Evidence Capsule (with fsync!) BEFORE returning HTTP 200 + MDN!
                let (vault_dir, _) = match self.vault.store_capsule(
                    &env_id,
                    "AS2",
                    "INBOUND",
                    &message_id,
                    Some(&body),
                    &unwrapped.payload,
                    Some(&mdn_bytes),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = self.db.release_message_id(Protocol::As2, &dedup_key, &env_id);
                        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                    }
                };

                let contrl_preview = if parsed.doc_format == "EDIFACT" && parsed.doc_type != "CONTRL" {
                    Some(generate_edifact_contrl(&parsed))
                } else {
                    None
                };

                // Evaluate Async MDN SSRF allowlist BEFORE committing so `ASYNC_MDN_DISPATCH` is persisted
                // inside the EXACT SAME atomic SQLite transaction as the `messages` row and Corner-4 jobs!
                let mut extra_jobs: Vec<PendingJobSpec> = Vec::new();
                let mut async_rdo_allowed: Option<String> = None;
                let mut async_rdo_blocked = false;
                if let Some(ref rdo_url) = async_rdo {
                    let allowlisted_partner_url = conn
                        .partner_async_mdn_url
                        .as_deref()
                        .filter(|a| !a.trim().is_empty())
                        .or_else(|| {
                            if conn.mdn_mode != "async" {
                                conn.async_mdn_url.as_deref().filter(|a| !a.trim().is_empty())
                            } else {
                                None
                            }
                        });
                    if allowlisted_partner_url.map_or(false, |a| rdo_url == a) {
                        async_rdo_allowed = Some(rdo_url.clone());
                        if self.durable_async_mdn {
                            extra_jobs.push(PendingJobSpec {
                                kind: "ASYNC_MDN_DISPATCH".into(),
                                message_uuid: env_id.clone(),
                                connection_id: Some(conn.id.clone()),
                                target_url: Some(rdo_url.clone()),
                                payload_json: serde_json::json!({
                                    "rdo_url": rdo_url,
                                    "mdn_ct": mdn_ct,
                                    "mdn_from": format_as2_id(&as2_to),
                                    "mdn_to": format_as2_id(&as2_from),
                                    "mdn_mid": mdn_message_id,
                                    "orig_mid": message_id,
                                    "vault_dir": vault_dir,
                                }),
                                max_attempts: 12,
                                delay_secs: 0,
                            });
                        }
                    } else {
                        async_rdo_blocked = true;
                    }
                }

                let record = MessageRecord {
                    id: env_id.clone(),
                    protocol: Protocol::As2,
                    direction: Direction::Inbound,
                    status: MessageStatus::Received,
                    connection_id: Some(conn.id.clone()),
                    partner_name: conn.name.clone(),
                    message_id: message_id.clone(),
                    sender_id: as2_from.clone(),
                    receiver_id: as2_to.clone(),
                    filename: unwrapped.filename.clone(),
                    content_type: unwrapped.inner_content_type.clone(),
                    payload_size: unwrapped.payload.len() as i64,
                    payload_sha256: payload_sha,
                    doc_format: parsed.doc_format.clone(),
                    doc_type: parsed.doc_type.clone(),
                    doc_number: parsed.doc_number.clone(),
                    control_ref: parsed.control_ref.clone(),
                    mic_computed: Some(unwrapped.mic_formatted.clone()),
                    mic_received: Some(unwrapped.mic_formatted.clone()),
                    cipher_used: unwrapped.cipher_used.clone(),
                    digest_used: unwrapped.digest_used.clone(),
                    signed: unwrapped.was_signed,
                    encrypted: unwrapped.was_encrypted,
                    compressed: unwrapped.was_compressed,
                    receipt_type: Some(if async_rdo.is_some() { "MDN-ASYNC" } else if dnt.is_some() { "MDN-SYNC" } else { "NONE" }.into()),
                    receipt_status: Some("SENT_PROCESSED".into()),
                    vault_dir: Some(vault_dir),
                    error_message: None,
                    headers: hdr_map,
                    metadata: serde_json::json!({
                        "summary_fields": parsed.summary_fields,
                        "line_count": parsed.line_count,
                        "mdn_content_type": mdn_ct,
                        "mdn_message_id": mdn_message_id,
                        "raw_wire_sha256": incoming_wire_sha,
                        "auto_contrl_ready": contrl_preview.is_some(),
                        "auto_contrl": contrl_preview,
                    }),
                    created_at: now,
                    updated_at: now,
                };

                let recv_detail = format!(
                    "Decrypted={} Verified={} Decompressed={} MIC={}",
                    unwrapped.was_encrypted, unwrapped.was_signed, unwrapped.was_compressed, unwrapped.mic_formatted
                );
                if let Err(e) = self.db.commit_inbound_atomically(
                    &record,
                    &extra_jobs,
                    &[
                        ("RECEIVED", recv_detail.as_str()),
                        ("WORM_COMMITTED", "Raw wire + payload + signed MDN fsynced to Evidence Vault"),
                    ],
                    self.transactional_corner4,
                ) {
                    let _ = self.db.release_message_id(Protocol::As2, &dedup_key, &env_id);
                    self.logs.error(
                        "AS2",
                        "nordgrid_as2::receiver",
                        Some(&message_id),
                        format!("Failed atomically committing inbound AS2 record & delivery jobs (refusing to issue MDN): {}", e),
                    );
                    return (StatusCode::INTERNAL_SERVER_ERROR, "Database persistence failed").into_response();
                }

                self.logs.info(
                    "AS2",
                    "nordgrid_as2::receiver",
                    Some(&message_id),
                    format!("Inbound AS2 RECEIVED ({} {} #{}) — document & delivery jobs atomically committed", parsed.doc_format, parsed.doc_type, parsed.doc_number),
                );

                // Wake production delivery worker (or run sandbox virtual webhook hook) AFTER atomic DB commit!
                if let Some(ref hook) = self.inbound_hook {
                    hook(record.clone(), unwrapped.payload.clone());
                }

                if async_rdo_blocked {
                    self.logs.warn(
                        "AS2",
                        "nordgrid_as2::receiver",
                        Some(&message_id),
                        format!("SSRF GUARD blocked unallowlisted Receipt-Delivery-Option URL: {}", async_rdo.as_deref().unwrap_or("")),
                    );
                    return (StatusCode::OK, "Received (Async MDN URL rejected by SSRF allowlist)").into_response();
                }
                if let Some(rdo_url) = async_rdo_allowed {
                    if self.durable_async_mdn {
                        return (StatusCode::OK, "Received; Async MDN queued").into_response();
                    }
                    let mdn_from = format_as2_id(&as2_to);
                    let mdn_to = format_as2_id(&as2_from);
                    let eng = self.clone();
                    let mid = message_id.clone();
                    let ct = mdn_ct.clone();
                    let mb = mdn_bytes.clone();
                    let mdn_mid = mdn_message_id.clone();
                    tokio::spawn(async move {
                        if let Err(e) = eng
                            .dispatch_async_mdn_once(&rdo_url, &ct, &mdn_from, &mdn_to, &mdn_mid, &mid, mb)
                            .await
                        {
                            eng.logs.error("AS2", "nordgrid_as2::async_mdn", Some(&mid), format!("{:#}", e));
                        }
                    });
                    return (StatusCode::OK, "Received; Async MDN dispatched").into_response();
                }

                if dnt.is_some() {
                    return build_http_mdn_response(StatusCode::OK, &mdn_ct, &as2_to, &as2_from, &mdn_message_id, mdn_bytes);
                }
                (StatusCode::OK, "Received").into_response()
            }
            // Says nothing about the document, so the partner must not get a negative receipt for it.
            Err(e) if e.is::<CertificateUnreadable>() => {
                let _ = self.db.release_message_id(Protocol::As2, &dedup_key, &env_id);
                self.try_again(&message_id, e)
            }
            Err(err) => {
                // Release dedup claim so failed/unauthenticated requests cannot poison legitimate retries
                let _ = self.db.release_message_id(Protocol::As2, &dedup_key, &env_id);
                self.logs.error("AS2", "nordgrid_as2::receiver", Some(&message_id), format!("Inbound AS2 verification/decrypt FAILED: {:#}", err));
                // Return RFC 4130 generic error token in MDN (avoids padding oracle / internal error leakage)
                let err_lower = format!("{:#}", err).to_lowercase();
                let rfc_reason = if err_lower.contains("insufficient-message-security") {
                    "insufficient-message-security"
                } else if err_lower.contains("decrypt") || err_lower.contains("enveloped") || err_lower.contains("cek") {
                    "decryption-failed"
                } else if err_lower.contains("signature") || err_lower.contains("digest") || err_lower.contains("cert") {
                    "authentication-failed"
                } else if err_lower.contains("decompress") || err_lower.contains("zip") {
                    "decompression-failed"
                } else {
                    "unexpected-processing-error"
                };
                let disp = format!("automatic-action/MDN-sent-automatically; processed/error: {}", rfc_reason);
                let mdn_mid = format!("<mdn-err-{}@nordgrid.local>", Uuid::now_v7());
                let (mdn_ct, mdn_bytes) = self
                    .create_mdn(&conn, &as2_to, &message_id, &disp, None, conn.mdn_signed, negotiate_micalg(&dno), false)
                    .unwrap_or_else(|_| ("text/plain".into(), rfc_reason.as_bytes().to_vec()));

                let fail_rec = MessageRecord {
                    id: env_id.clone(),
                    protocol: Protocol::As2,
                    direction: Direction::Inbound,
                    status: MessageStatus::Failed,
                    connection_id: Some(conn.id.clone()),
                    partner_name: conn.name.clone(),
                    message_id: message_id.clone(),
                    sender_id: as2_from.clone(),
                    receiver_id: as2_to.clone(),
                    filename: "rejected.bin".into(),
                    content_type,
                    payload_size: body.len() as i64,
                    payload_sha256: sha256_hex(&body),
                    doc_format: "ERROR".into(),
                    doc_type: "REJECTED".into(),
                    doc_number: "-".into(),
                    control_ref: "-".into(),
                    mic_computed: None,
                    mic_received: None,
                    cipher_used: None,
                    digest_used: None,
                    signed: false,
                    encrypted: false,
                    compressed: false,
                    receipt_type: Some("MDN-ERROR".into()),
                    receipt_status: Some(disp),
                    vault_dir: None,
                    error_message: Some(format!("{:#}", err)),
                    headers: hdr_map,
                    metadata: serde_json::json!({}),
                    created_at: now,
                    updated_at: now,
                };
                let _ = self.db.save_message(&fail_rec, "FAILED", format!("{:#}", err));
                build_http_mdn_response(StatusCode::OK, &mdn_ct, &as2_to, &as2_from, &mdn_mid, mdn_bytes)
            }
        }
    }

    /// Inbound AS2 1.2 Async MDN callback receiver (`/as2/mdn`).
    /// Strictly enforces state transitions, mandatory AS2 identity headers, optional IP allowlist / Basic Auth,
    /// cryptographic verification BEFORE vault persistence, and idempotency so forged callbacks can never overwrite
    /// legal evidence or delivered status.
    pub async fn handle_async_mdn(&self, headers: HeaderMap, body: Bytes) -> Response {
        self.handle_async_mdn_with_peer(headers, body, None).await
    }

    /// Runs to the end even if the partner hangs up, since saving the receipt may have to wait for storage.
    pub async fn handle_async_mdn_with_peer(
        &self,
        headers: HeaderMap,
        body: Bytes,
        peer_ip: Option<IpAddr>,
    ) -> Response {
        let engine = self.clone();
        tokio::spawn(off_workers(async move { engine.receive_async_mdn(headers, body, peer_ip).await }))
            .await
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }

    async fn receive_async_mdn(&self, headers: HeaderMap, body: Bytes, peer_ip: Option<IpAddr>) -> Response {
        let as2_from = hdr_as2_id(&headers, "as2-from").unwrap_or_default();
        let as2_to = hdr_as2_id(&headers, "as2-to").unwrap_or_default();
        let content_type = hdr(&headers, "content-type").unwrap_or_default();
        let mdn_msg_id = hdr(&headers, "message-id").unwrap_or_else(|| "<async-mdn>".into());

        self.logs.info(
            "AS2",
            "nordgrid_as2::async_mdn",
            Some(&mdn_msg_id),
            format!("Inbound Async MDN POST from '{}' -> '{}' ({} bytes)", as2_from, as2_to, body.len()),
        );

        if as2_from.is_empty() || as2_to.is_empty() || content_type.is_empty() || body.is_empty() {
            return (StatusCode::BAD_REQUEST, "Missing mandatory AS2-From/AS2-To/Content-Type headers or empty body").into_response();
        }

        // Authenticate partnership & enforce IP allowlist / HTTP Basic Auth BEFORE probing Message-ID existence
        let conn = match self.find_inbound_connection(&as2_from, &as2_to) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return (StatusCode::FORBIDDEN, "No matching AS2 partnership for Async MDN").into_response();
            }
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };
        if !conn.as2_allowed_ips.is_empty() {
            let ip_ok = peer_ip.map_or(false, |ip| ip_matches_allowlist(ip, &conn.as2_allowed_ips));
            if !ip_ok {
                self.logs.warn(
                    "AS2",
                    "nordgrid_as2::ip_filter",
                    Some(&mdn_msg_id),
                    format!("Async MDN IP_BLOCKED for '{}': peer {:?} not in {:?}", conn.name, peer_ip, conn.as2_allowed_ips),
                );
                return (StatusCode::FORBIDDEN, "Source IP not permitted for this AS2 partnership").into_response();
            }
        }
        if let Some(ref req_user) = conn.inbound_http_auth_user.as_deref().filter(|s| !s.is_empty()) {
            let req_pass = conn.inbound_http_auth_pass.as_deref().unwrap_or("");
            if !verify_basic_auth(&headers, req_user, req_pass) {
                let mut resp = (StatusCode::UNAUTHORIZED, "AS2 HTTP Basic Auth required").into_response();
                resp.headers_mut().insert(
                    "www-authenticate",
                    HeaderValue::from_static("Basic realm=\"NORDGRID AS2\""),
                );
                return resp;
            }
        }

        // Extract Original-Message-ID from the machine-readable notification section to locate the outbound message
        let body_lossy = String::from_utf8_lossy(&body);
        let notif_preview = extract_mdn_notification_part(&body_lossy);
        let Some(orig_msg_id) = extract_mdn_field(&notif_preview, "Original-Message-ID") else {
            self.logs.warn("AS2", "nordgrid_as2::async_mdn", Some(&mdn_msg_id), "Async MDN missing Original-Message-ID");
            return (StatusCode::BAD_REQUEST, "Async MDN missing Original-Message-ID").into_response();
        };

        let candidates = match self.db.find_outbound_messages_by_message_id(Protocol::As2, &orig_msg_id) {
            Ok(v) if !v.is_empty() => v,
            Ok(_) => {
                self.logs.warn("AS2", "nordgrid_as2::async_mdn", Some(&orig_msg_id), "Async MDN refers to unknown outbound Message-ID");
                return (StatusCode::NOT_FOUND, format!("Unknown Original-Message-ID: {}", orig_msg_id)).into_response();
            }
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        };

        // Filter strictly to partnership-matching rows (case-insensitive AS2 IDs per RFC 4130)
        let partner_rows: Vec<MessageRecord> = candidates
            .into_iter()
            .filter(|r| {
                r.receiver_id.eq_ignore_ascii_case(&as2_from)
                    && r.sender_id.eq_ignore_ascii_case(&as2_to)
            })
            .collect();
        if partner_rows.is_empty() {
            self.logs.warn("AS2", "nordgrid_as2::async_mdn", Some(&orig_msg_id), "Rejected Async MDN with mismatched AS2-From/AS2-To");
            return (StatusCode::FORBIDDEN, "Async MDN AS2-From/AS2-To does not match original transfer").into_response();
        }

        // Restrict callbacks strictly to Async MDN deliveries
        let async_rows: Vec<MessageRecord> = partner_rows
            .into_iter()
            .filter(|r| r.receipt_type.as_deref() == Some("MDN-ASYNC") || r.receipt_type.as_deref() == Some("RETRY_SUPERSEDED"))
            .collect();
        if async_rows.is_empty() {
            self.logs.warn("AS2", "nordgrid_as2::async_mdn", Some(&orig_msg_id), "Rejected Async MDN callback for non-async outbound message");
            return (StatusCode::CONFLICT, "Target message does not expect an Async MDN").into_response();
        }

        // Terminal deliveries are immutable & idempotent (forged callbacks can never flip DELIVERED -> FAILED)
        if async_rows.iter().any(|r| r.status == MessageStatus::Delivered) {
            return (StatusCode::OK, "Async MDN already verified").into_response();
        }

        // Select the highest-priority ELIGIBLE non-superseded row BEFORE rejecting with 409 Conflict!
        // Prevents a newer non-5xx failed retry (e.g. HTTP_409) from shadowing a recoverable earlier attempt.
        let is_recoverable_row = |r: &MessageRecord| -> bool {
            if r.receipt_type.as_deref() != Some("MDN-ASYNC") {
                return false;
            }
            matches!(r.status, MessageStatus::Sent | MessageStatus::Pending)
                || (r.status == MessageStatus::Failed
                    && matches!(
                        r.receipt_status.as_deref(),
                        Some("ASYNC_MDN_TIMEOUT")
                            | Some("TRANSPORT_ERROR")
                            | Some("INTERRUPTED_ON_SHUTDOWN")
                            | Some("HTTP_408")
                            | Some("HTTP_429")
                            | Some("HTTP_500")
                            | Some("HTTP_502")
                            | Some("HTTP_503")
                            | Some("HTTP_504")
                    ))
        };
        let Some(mut record) = async_rows.iter().find(|r| is_recoverable_row(r)).cloned() else {
            return (StatusCode::CONFLICT, "No recoverable Async MDN message row found").into_response();
        };

        let mut verify_conn = record
            .connection_id
            .as_deref()
            .and_then(|cid| self.db.get_connection(cid).ok().flatten())
            .unwrap_or(conn);
        if record
            .headers
            .get("Disposition-Notification-Options")
            .map_or(false, |v| v.to_ascii_lowercase().contains("signed-receipt-protocol"))
        {
            verify_conn.mdn_signed = true;
        }

        match self.verify_and_store_mdn(&verify_conn, &mut record, &content_type, &body).await {
            Ok(()) => {
                // Supersede any other non-delivered sibling retry rows for THIS partnership so no timeout alert fires!
                for sib in &async_rows {
                    if sib.id != record.id && sib.status != MessageStatus::Delivered {
                        let _ = self.db.mark_message_superseded(
                            &sib.id,
                            &record.id,
                            &format!("SUPERSEDED_BY_ASYNC_MDN ({})", record.id),
                        );
                    }
                }
                self.logs.info(
                    "AS2",
                    "nordgrid_as2::async_mdn",
                    Some(&orig_msg_id),
                    format!("Async MDN VERIFIED for '{}' -> DELIVERED", record.partner_name),
                );
                (StatusCode::OK, "Async MDN verified").into_response()
            }
            Err(MdnVerifyError::StorageFailed(e)) => {
                self.logs.error(
                    "AS2",
                    "nordgrid_as2::async_mdn",
                    Some(&orig_msg_id),
                    format!("Retryable storage error persisting Async MDN: {:#}", e),
                );
                (StatusCode::INTERNAL_SERVER_ERROR, "Failed persisting Async MDN receipt; please retry").into_response()
            }
            Err(MdnVerifyError::PartnerRejected(e)) => {
                // Only a cryptographically authenticated partner rejection transitions the record to FAILED
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("ASYNC_MDN_REJECTED".into());
                record.error_message = Some(format!("{:#}", e));
                record.updated_at = Utc::now();
                if let Err(db_err) = self.db.save_message(&record, "MDN_FAILED", format!("Authenticated Async MDN rejection: {:#}", e)) {
                    self.logs.error("AS2", "nordgrid_as2::async_mdn", Some(&orig_msg_id), format!("Failed saving Async MDN rejection: {}", db_err));
                    return (StatusCode::INTERNAL_SERVER_ERROR, "Failed persisting Async MDN rejection; please retry").into_response();
                }
                self.logs.error("AS2", "nordgrid_as2::async_mdn", Some(&orig_msg_id), format!("Partner Async MDN rejected message: {:#}", e));
                (StatusCode::OK, "Async MDN rejection recorded").into_response()
            }
            Err(MdnVerifyError::AuthFailed(e)) => {
                // Unauthenticated / invalid signature / bad MIC: do NOT mutate record status or vault evidence!
                let _ = self.db.add_event(&record.id, "ASYNC_MDN_REJECTED_UNVERIFIED", format!("Rejected unverified Async MDN: {:#}", e));
                self.logs.warn("AS2", "nordgrid_as2::async_mdn", Some(&orig_msg_id), format!("Ignored unverified Async MDN callback: {:#}", e));
                (StatusCode::BAD_REQUEST, format!("Async MDN verification failed: {:#}", e)).into_response()
            }
        }
    }

    fn try_again(&self, message_id: &str, e: anyhow::Error) -> Response {
        self.logs.error("AS2", "nordgrid_as2::receiver", Some(message_id), format!("Cannot check the message right now: {e:#}"));
        (StatusCode::INTERNAL_SERVER_ERROR, "Try again later").into_response()
    }

    fn find_inbound_connection(&self, as2_from: &str, as2_to: &str) -> Result<Option<PartnerConnection>> {
        if let Some(c) = self.db.find_as2_connection(as2_from, as2_to)? {
            return Ok(Some(c));
        }
        if self.strict_asymmetric {
            return Ok(None);
        }
        // Also support loopback test connections where local_id sent to remote_id on the same box
        let all = self.db.list_connections()?;
        Ok(all.into_iter().find(|c| {
            c.enabled
                && c.protocol == Protocol::As2
                && c.local_id.eq_ignore_ascii_case(as2_from)
                && c.remote_id.eq_ignore_ascii_case(as2_to)
        }))
    }

    fn unwrap_inbound(
        &self,
        conn: &PartnerConnection,
        content_type: &str,
        outer_cte: &str,
        outer_cd: &str,
        body: &[u8],
        dno: &str,
    ) -> Result<UnwrappedAs2> {
        let mut cur_ct = content_type.to_string();
        let mut cur_cte = outer_cte.to_lowercase();
        let mut cur_bytes = body.to_vec();
        let mut cur_has_mime_headers = false;
        let mut cur_full_mime: Option<Vec<u8>> = None;
        let mut was_encrypted = false;
        let mut was_compressed = false;
        let mut cipher_used = None;

        // Determine decryption private key (strict_asymmetric uses ONLY our local private key!)
        let mut decrypt_keys = Vec::new();
        if let Some(ref alias) = conn.local_cert_alias {
            if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                if let Some(k) = c.pem_key { decrypt_keys.push(k); }
            }
        }
        if !self.strict_asymmetric {
            if let Some(ref alias) = conn.partner_cert_alias {
                if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                    if let Some(k) = c.pem_key { decrypt_keys.push(k); }
                }
            }
        }

        // 1. Decrypt if CMS EnvelopedData (supports both binary DER and base64 Content-Transfer-Encoding,
        //    and inspects CMS OID even when optional smime-type parameter is omitted)
        let is_pkcs7 = cur_ct.to_lowercase().contains("pkcs7-mime");
        let maybe_cms_bytes = if is_pkcs7 {
            decode_pkcs7_bytes(&cur_bytes, &cur_cte)?
        } else {
            Vec::new()
        };
        let is_enveloped = is_pkcs7
            && (cur_ct.to_lowercase().contains("enveloped-data") || is_cms_enveloped_data(&maybe_cms_bytes));

        if is_enveloped {
            let mut decrypted = None;
            let mut last_err = anyhow!("no local private key available for decryption");
            for key_pem in &decrypt_keys {
                match cms_decrypt_rsa(&maybe_cms_bytes, key_pem) {
                    Ok(res) => { decrypted = Some(res); break; }
                    Err(e) => last_err = e,
                }
            }
            let (plain, alg) = decrypted.ok_or(last_err)?;
            was_encrypted = true;
            cipher_used = Some(alg);

            // Preserve full decrypted MIME entity (for unsigned+encrypted MIC & filename!), while inspecting its Content-Type
            let (hdr_part, inner_body) = split_mime_headers_and_body(&plain);
            if let Some(inner_ct) = extract_mime_header(&hdr_part, "content-type") {
                cur_full_mime = Some(plain);
                cur_has_mime_headers = true;
                cur_ct = inner_ct;
                cur_cte = extract_mime_header(&hdr_part, "content-transfer-encoding")
                    .unwrap_or_default()
                    .to_lowercase();
                cur_bytes = inner_body;
            } else {
                cur_bytes = plain;
                cur_has_mime_headers = false;
                cur_full_mime = None;
                cur_cte.clear();
            }
        } else if conn.require_encrypted {
            bail!("insufficient-message-security: unencrypted AS2 message rejected by policy");
        }

        // 1b. Handle RFC 5402 sign-before-compress (CompressedData wrapping multipart/signed)
        //     Only decompress BEFORE signature check if the inner decompressed entity is multipart/signed;
        //     for unsigned compressed messages, decompress after MIC or keep entity intact so MIC matches!
        if cur_ct.to_lowercase().contains("pkcs7-mime") {
            let cms_bytes = decode_pkcs7_bytes(&cur_bytes, &cur_cte)?;
            if cur_ct.to_lowercase().contains("compressed-data") || is_cms_compressed_data(&cms_bytes) {
                let decompressed = cms_decompress_zlib(&cms_bytes)
                    .context("RFC 5402 CMS decompress (outer) failed")?;
                let (hdr_part, inner_body) = split_mime_headers_and_body(&decompressed);
                let inner_ct_opt = extract_mime_header(&hdr_part, "content-type");
                if inner_ct_opt
                    .as_deref()
                    .map_or(false, |ct| ct.to_lowercase().contains("multipart/signed"))
                {
                    was_compressed = true;
                    cur_ct = inner_ct_opt.unwrap();
                    cur_cte = extract_mime_header(&hdr_part, "content-transfer-encoding")
                        .unwrap_or_default()
                        .to_lowercase();
                    cur_bytes = inner_body;
                    cur_has_mime_headers = true;
                    cur_full_mime = Some(decompressed);
                }
            }
        }

        // 2. Verify Signature if multipart/signed
        let mut was_signed = false;
        let mut digest_used = None;
        let entity_for_mic: Vec<u8>;
        let entity_has_mime_headers: bool;

        if cur_ct.to_lowercase().contains("multipart/signed") {
            let boundary = extract_boundary(&cur_ct).ok_or_else(|| anyhow!("multipart/signed missing boundary"))?;
            let (signed_entity, sig_der) = split_multipart_signed(&cur_bytes, &boundary)?;

            let mut candidate_certs = Vec::new();
            let aliases: Vec<&Option<String>> = if self.strict_asymmetric {
                vec![&conn.partner_cert_alias, &conn.partner_fallback_cert_alias]
            } else {
                vec![&conn.partner_cert_alias, &conn.partner_fallback_cert_alias, &conn.local_cert_alias]
            };
            for alias_opt in aliases {
                if let Some(alias) = alias_opt {
                    if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                        candidate_certs.push(c.pem_cert);
                    }
                }
            }
            let mut verified_alg = None;
            let mut last_err = anyhow!("no trusted partner certificate found for signature verification");
            for cert_pem in &candidate_certs {
                match cms_verify_detached(&signed_entity, &sig_der, cert_pem) {
                    Ok(alg) => { verified_alg = Some(alg); break; }
                    Err(e) => last_err = e,
                }
            }
            digest_used = Some(verified_alg.ok_or(last_err)?);
            was_signed = true;
            entity_for_mic = signed_entity;
            entity_has_mime_headers = true;
        } else if conn.require_signed {
            bail!("insufficient-message-security: unsigned AS2 message rejected by policy");
        } else if let Some(full_mime) = cur_full_mime {
            // Encrypted + unsigned: MIC covers full decrypted MIME entity (preserves headers & filename!)
            entity_for_mic = full_mime;
            entity_has_mime_headers = cur_has_mime_headers;
        } else {
            // Unencrypted + unsigned: raw HTTP body has NO embedded MIME headers (never split on blank lines!)
            entity_for_mic = cur_bytes;
            entity_has_mime_headers = false;
        }

        // 3. Compute RFC 4130 / RFC 5402 MIC over authenticated entity (prefer verified digest when signed)
        let requested_alg = digest_used
            .as_deref()
            .unwrap_or_else(|| negotiate_micalg(dno));
        let (mic_b64, mic_alg) = compute_mic(&entity_for_mic, requested_alg);
        let mic_formatted = format!("{}, {}", mic_b64, mic_alg);

        // 4. Parse inner MIME headers ONLY when entity actually carries MIME headers (fixes unsigned XML truncation!)
        let (mut inner_hdrs, mut inner_body, mut inner_content_type, mut inner_cte) = if entity_has_mime_headers {
            let (h, b) = split_mime_headers_and_body(&entity_for_mic);
            let ct = extract_mime_header(&h, "content-type").unwrap_or_else(|| cur_ct.clone());
            let cte = extract_mime_header(&h, "content-transfer-encoding")
                .unwrap_or_else(|| cur_cte.clone())
                .to_lowercase();
            (h, b, ct, cte)
        } else {
            (String::new(), entity_for_mic, cur_ct.clone(), cur_cte.clone())
        };

        if inner_content_type.to_lowercase().contains("pkcs7-mime") {
            let cms_bytes = decode_pkcs7_bytes(&inner_body, &inner_cte)?;
            if inner_content_type.to_lowercase().contains("compressed-data") || is_cms_compressed_data(&cms_bytes) {
                let decompressed = cms_decompress_zlib(&cms_bytes)
                    .context("RFC 5402 CMS decompress (inner) failed")?;
                was_compressed = true;
                let (h2, b2) = split_mime_headers_and_body(&decompressed);
                if let Some(ct2) = extract_mime_header(&h2, "content-type") {
                    inner_hdrs = h2;
                    inner_body = b2;
                    inner_content_type = ct2;
                    inner_cte = extract_mime_header(&inner_hdrs, "content-transfer-encoding")
                        .unwrap_or_default()
                        .to_lowercase();
                } else {
                    inner_body = decompressed;
                    inner_cte.clear();
                }
            }
        }

        let filename = extract_mime_header(&inner_hdrs, "content-disposition")
            .and_then(|cd| extract_filename_param(&cd))
            .or_else(|| extract_filename_param(outer_cd))
            .unwrap_or_else(|| "payload.edi".into());

        let payload = if inner_cte.contains("base64") {
            let b64_clean: String = String::from_utf8_lossy(&inner_body)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(b64_clean)
                .context("decode base64 inner AS2 payload")?
        } else {
            inner_body
        };

        Ok(UnwrappedAs2 {
            payload,
            inner_content_type,
            filename,
            mic_formatted,
            was_signed,
            was_encrypted,
            was_compressed,
            cipher_used,
            digest_used,
        })
    }

    fn create_mdn(
        &self,
        conn: &PartnerConnection,
        receiver_as2_id: &str,
        orig_msg_id: &str,
        disposition: &str,
        mic: Option<&str>,
        signed: bool,
        micalg: &str,
        use_fallback_cert: bool,
    ) -> Result<(String, Vec<u8>)> {
        let rpt_boundary = format!("----=_NordgridMDN_{}", &Uuid::new_v4().to_string()[..12]);
        // RFC 4130 §7.4.3: both Original-Recipient and Final-Recipient identify the AS2 receiver
        let mut mdn_fields = format!(
            "Reporting-UA: NORDGRID/0.1 ({})\r\nOriginal-Recipient: rfc822; {}\r\nFinal-Recipient: rfc822; {}\r\nOriginal-Message-ID: {}\r\nDisposition: {}\r\n",
            receiver_as2_id, receiver_as2_id, receiver_as2_id, orig_msg_id, disposition
        );
        if let Some(m) = mic {
            mdn_fields.push_str(&format!("Received-Content-MIC: {}\r\n", m));
        }

        let report_body = format!(
            "Content-Type: multipart/report; report-type=disposition-notification; boundary=\"{b}\"\r\n\r\n--{b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nMessage {id} processed by NORDGRID AS2 Engine.\r\nDisposition: {disp}\r\n\r\n--{b}\r\nContent-Type: message/disposition-notification\r\n\r\n{fields}\r\n--{b}--\r\n",
            b = rpt_boundary,
            id = orig_msg_id,
            disp = disposition,
            fields = mdn_fields
        );

        if !signed {
            return Ok((
                format!("multipart/report; report-type=disposition-notification; boundary=\"{}\"", rpt_boundary),
                report_body.into_bytes(),
            ));
        }

        // Sign MDN with local key (or fallback cert when testing zero-downtime cert rotation; loopback fallback only when !strict_asymmetric)
        let candidate_aliases: Vec<Option<&str>> = if use_fallback_cert && self.fallback_sign_alias.is_some() {
            self.logs.info("AS2", "nordgrid_as2::fault", Some(orig_msg_id), "CERT ROTATION TEST: signing MDN with fallback certificate");
            vec![self.fallback_sign_alias.as_deref(), conn.local_cert_alias.as_deref()]
        } else if self.strict_asymmetric {
            vec![conn.local_cert_alias.as_deref()]
        } else {
            vec![conn.partner_cert_alias.as_deref(), conn.local_cert_alias.as_deref()]
        };
        let signer_cert = candidate_aliases
            .into_iter()
            .flatten()
            .filter_map(|alias| self.db.get_certificate_by_alias(alias).transpose())
            .find(|c| c.as_ref().map_or(true, |c| c.pem_key.is_some()))
            .transpose()?
            .ok_or_else(|| anyhow!("no private key available to sign MDN (refusing silent unsigned downgrade)"))?;

        let key_pem = signer_cert.pem_key.as_deref().unwrap();
        let sig_der = cms_sign_detached_with_alg(report_body.as_bytes(), &signer_cert.pem_cert, key_pem, micalg)?;
        let sig_boundary = format!("----=_NordgridMDNSig_{}", &Uuid::new_v4().to_string()[..12]);
        let mut signed_mdn = Vec::new();
        signed_mdn.extend_from_slice(format!("--{}\r\n", sig_boundary).as_bytes());
        signed_mdn.extend_from_slice(report_body.as_bytes());
        signed_mdn.extend_from_slice(format!(
            "\r\n--{}\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n",
            sig_boundary
        ).as_bytes());
        signed_mdn.extend_from_slice(encode_base64_mime(&sig_der).as_bytes());
        signed_mdn.extend_from_slice(format!("\r\n--{}--\r\n", sig_boundary).as_bytes());

        Ok((
            format!(
                "multipart/signed; protocol=\"application/pkcs7-signature\"; micalg={}; boundary=\"{}\"",
                micalg, sig_boundary
            ),
            signed_mdn,
        ))
    }
}

enum MdnVerifyError {
    /// Signature invalid, unsigned downgrade, Original-Message-ID mismatch, MIC mismatch, or malformed MDN.
    AuthFailed(anyhow::Error),
    /// Cryptographically authenticated partner MDN explicitly reported a negative/error Disposition.
    PartnerRejected(anyhow::Error),
    /// Local document vault or SQLite failure, also when reading the certificate (retryable; must return HTTP 500 on Async MDN).
    StorageFailed(anyhow::Error),
}

impl std::fmt::Display for MdnVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MdnVerifyError::AuthFailed(e)
            | MdnVerifyError::PartnerRejected(e)
            | MdnVerifyError::StorageFailed(e) => write!(f, "{:#}", e),
        }
    }
}

struct UnwrappedAs2 {
    payload: Vec<u8>,
    inner_content_type: String,
    filename: String,
    mic_formatted: String,
    was_signed: bool,
    was_encrypted: bool,
    was_compressed: bool,
    cipher_used: Option<String>,
    digest_used: Option<String>,
}

/// Parses RFC 4130 `Disposition-Notification-Options` `signed-receipt-micalg` preference order
/// and selects the first supported digest algorithm (`sha-256`, `sha-384`, `sha-512`).
fn negotiate_micalg(dno: &str) -> &'static str {
    for param in dno.split(';') {
        if let Some((k, v)) = param.split_once('=') {
            if k.trim().eq_ignore_ascii_case("signed-receipt-micalg") {
                for tok in v.split(',').map(|t| t.trim().to_ascii_lowercase().replace('_', "-")) {
                    match tok.as_str() {
                        "sha-256" | "sha256" => return "sha-256",
                        "sha-384" | "sha384" => return "sha-384",
                        "sha-512" | "sha512" => return "sha-512",
                        _ => {}
                    }
                }
            }
        }
    }
    "sha-256"
}

fn split_mic_pair(mic: &str) -> (String, String) {
    let mut parts = mic.splitn(2, ',');
    let hash = parts.next().unwrap_or("").trim().to_string();
    let alg = parts
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('_', "-");
    let norm_alg = match alg.as_str() {
        "sha256" | "sha-256" => "sha-256".to_string(),
        "sha384" | "sha-384" => "sha-384".to_string(),
        "sha512" | "sha-512" => "sha-512".to_string(),
        other => other.to_string(),
    };
    (hash, norm_alg)
}

/// Extracts ONLY the machine-readable `message/disposition-notification` sub-part from an MDN report
/// so human-readable Part 1 text can never spoof Disposition / Original-Message-ID / Received-Content-MIC.
fn extract_mdn_notification_part(report: &str) -> String {
    let lower = report.to_ascii_lowercase();
    if let Some(pos) = lower.find("message/disposition-notification") {
        let tail = &report[pos..];
        let body = if let Some(sep) = tail.find("\r\n\r\n") {
            &tail[sep + 4..]
        } else if let Some(sep) = tail.find("\n\n") {
            &tail[sep + 2..]
        } else {
            tail
        };
        // Stop at the next MIME boundary line (`--...`)
        let mut out = String::new();
        for line in body.lines() {
            if line.starts_with("--") {
                break;
            }
            out.push_str(line.trim_end_matches('\r'));
            out.push('\n');
        }
        if !out.trim().is_empty() {
            return out;
        }
    }
    report.to_string()
}

/// Formats an AS2-From / AS2-To value per RFC 4130 §6.2 (quotes values containing spaces or specials).
fn format_as2_id(id: &str) -> String {
    let clean = sanitize_header_token(id);
    if clean.chars().any(|c| c.is_whitespace() || matches!(c, '(' | ')' | '<' | '>' | '@' | ',' | ';' | ':' | '\\' | '/' | '[' | ']' | '?' | '=')) {
        format!("\"{}\"", clean)
    } else {
        clean
    }
}

fn decode_pkcs7_bytes(raw: &[u8], cte: &str) -> Result<Vec<u8>> {
    // Raw ASN.1 DER/BER ContentInfo always starts with SEQUENCE tag 0x30
    if cte.contains("base64") || (!raw.is_empty() && raw[0] != 0x30) {
        let b64_clean: String = String::from_utf8_lossy(raw)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&b64_clean) {
            return Ok(decoded);
        }
    }
    Ok(raw.to_vec())
}

fn build_http_mdn_response(
    status: StatusCode,
    content_type: &str,
    as2_from: &str,
    as2_to: &str,
    mdn_message_id: &str,
    body: Vec<u8>,
) -> Response {
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(content_type) {
        h.insert("content-type", v);
    }
    h.insert("as2-version", HeaderValue::from_static("1.2"));
    h.insert("mime-version", HeaderValue::from_static("1.0"));
    if let Ok(v) = HeaderValue::from_str(&format_as2_id(as2_from)) {
        h.insert("as2-from", v);
    }
    if let Ok(v) = HeaderValue::from_str(&format_as2_id(as2_to)) {
        h.insert("as2-to", v);
    }
    if let Ok(v) = HeaderValue::from_str(&sanitize_header_token(mdn_message_id)) {
        h.insert("message-id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&Utc::now().to_rfc2822()) {
        h.insert("date", v);
    }
    resp
}

fn verify_basic_auth(headers: &HeaderMap, expected_user: &str, expected_pass: &str) -> bool {
    let Some(raw) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((scheme, b64)) = raw.trim().split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(creds) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((user, pass)) = creds.split_once(':') else {
        return false;
    };
    ct_eq_str(user, expected_user) && ct_eq_str(pass, expected_pass)
}

fn hdr(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Reads an AS2-From / AS2-To header and strips optional RFC 4130 §6.2 surrounding double quotes.
fn hdr_as2_id(headers: &HeaderMap, name: &str) -> Option<String> {
    hdr(headers, name).map(|s| s.trim_matches('"').trim().to_string()).filter(|s| !s.is_empty())
}

fn encode_base64_mime(data: &[u8]) -> String {
    let raw = base64::engine::general_purpose::STANDARD.encode(data);
    raw.as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn sanitize_header_token(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '"' && !c.is_control())
        .collect()
}

fn extract_boundary(ct: &str) -> Option<String> {
    for part in ct.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("boundary") {
                let b = v.trim().trim_matches('"').trim_matches('\'').to_string();
                if !b.is_empty() {
                    return Some(b);
                }
            }
        }
    }
    None
}

fn split_multipart_signed(data: &[u8], boundary: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    if boundary.is_empty() {
        bail!("malformed multipart/signed: empty boundary");
    }
    let delim = format!("--{}", boundary);
    let delim_bytes = delim.as_bytes();
    // Anchor boundary matches to line-start AND require RFC 2046 delimiter end (\r, \n, whitespace, `--`, or EOF)
    // so an inner boundary sharing a prefix (e.g. `--Part_inner`) never matches `--Part`.
    let positions: Vec<usize> = data
        .windows(delim_bytes.len())
        .enumerate()
        .filter_map(|(i, w)| {
            if w != delim_bytes || (i > 0 && data[i - 1] != b'\n') {
                return None;
            }
            let after = i + delim_bytes.len();
            let valid_end = match data.get(after) {
                None => true,
                Some(b'\r' | b'\n' | b' ' | b'\t') => true,
                Some(b'-') => data.get(after + 1) == Some(&b'-'),
                _ => false,
            };
            if valid_end { Some(i) } else { None }
        })
        .collect();
    if positions.len() < 3 {
        bail!("malformed multipart/signed: expected at least 3 boundary markers, found {}", positions.len());
    }

    // Part 1: signed entity (strip leading CRLF after first boundary and trailing CRLF before second boundary)
    let mut p1_start = positions[0] + delim_bytes.len();
    if data.get(p1_start..p1_start + 2) == Some(b"\r\n") { p1_start += 2; }
    else if data.get(p1_start) == Some(&b'\n') { p1_start += 1; }
    let mut p1_end = positions[1];
    if p1_end >= 2 && &data[p1_end - 2..p1_end] == b"\r\n" { p1_end -= 2; }
    else if p1_end >= 1 && data[p1_end - 1] == b'\n' { p1_end -= 1; }
    if p1_start > p1_end {
        bail!("malformed multipart/signed: empty or overlapping part 1");
    }
    let signed_entity = data[p1_start..p1_end].to_vec();

    // Part 2: CMS signature
    let mut p2_start = positions[1] + delim_bytes.len();
    if data.get(p2_start..p2_start + 2) == Some(b"\r\n") { p2_start += 2; }
    else if data.get(p2_start) == Some(&b'\n') { p2_start += 1; }
    let p2_end = positions[2];
    if p2_start > p2_end {
        bail!("malformed multipart/signed: empty or overlapping part 2");
    }
    let p2_slice = &data[p2_start..p2_end];
    let (sig_hdrs, mut sig_body) = split_mime_headers_and_body(p2_slice);
    let cte = extract_mime_header(&sig_hdrs, "content-transfer-encoding")
        .unwrap_or_default()
        .to_lowercase();
    let sig_der = if cte.contains("binary") {
        if sig_body.ends_with(b"\r\n") {
            sig_body.truncate(sig_body.len() - 2);
        } else if sig_body.ends_with(b"\n") {
            sig_body.truncate(sig_body.len() - 1);
        }
        sig_body
    } else {
        let b64_clean: String = String::from_utf8_lossy(&sig_body)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64_clean)
            .context("decode base64 CMS signature in multipart/signed")?
    };

    Ok((signed_entity, sig_der))
}

fn split_mime_headers_and_body(data: &[u8]) -> (String, Vec<u8>) {
    if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
        let h = String::from_utf8_lossy(&data[..pos]).to_string();
        return (h, data[pos + 4..].to_vec());
    }
    if let Some(pos) = data.windows(2).position(|w| w == b"\n\n") {
        let h = String::from_utf8_lossy(&data[..pos]).to_string();
        return (h, data[pos + 2..].to_vec());
    }
    (String::new(), data.to_vec())
}

/// Unfolds RFC 5322 continuation lines (`\r\n ` / `\r\n\t` / `\n ` / `\n\t`) into logical header lines.
fn unfold_headers(headers: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in headers.lines() {
        let line = raw_line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !lines.is_empty() {
            let last = lines.last_mut().unwrap();
            last.push(' ');
            last.push_str(line.trim());
        } else {
            lines.push(line.to_string());
        }
    }
    lines
}

fn extract_mime_header(headers: &str, key: &str) -> Option<String> {
    for line in unfold_headers(headers) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_filename_param(cd: &str) -> Option<String> {
    for part in cd.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            if k.trim().eq_ignore_ascii_case("filename") {
                let clean: String = v
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .chars()
                    .filter(|c| *c != '/' && *c != '\\' && !c.is_control())
                    .collect();
                if !clean.is_empty() && clean != "." && clean != ".." {
                    return Some(clean);
                }
            }
        }
    }
    None
}

fn extract_mdn_field(text: &str, name: &str) -> Option<String> {
    for line in unfold_headers(text) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfolds_folded_mime_headers_and_extracts_boundary_and_filename() {
        let folded = "Content-Type: multipart/signed;\r\n\tprotocol=\"application/pkcs7-signature\";\r\n Boundary=\"----=_Part_123\"\r\nContent-Disposition: attachment;\r\n  FILENAME=\"GRANVIK_ORDER.edi\"";
        let ct = extract_mime_header(folded, "content-type").unwrap();
        assert_eq!(extract_boundary(&ct).as_deref(), Some("----=_Part_123"));
        let cd = extract_mime_header(folded, "content-disposition").unwrap();
        assert_eq!(extract_filename_param(&cd).as_deref(), Some("GRANVIK_ORDER.edi"));
    }

    #[test]
    fn split_multipart_signed_ignores_inline_boundary_and_rejects_overlap() {
        let body = b"--B1\r\nContent-Type: text/plain\r\n\r\nbody mentioning --B1 inline\r\n--B1\r\nContent-Transfer-Encoding: base64\r\n\r\nAQID\r\n--B1--\r\n";
        let (part1, sig) = split_multipart_signed(body, "B1").unwrap();
        assert!(String::from_utf8_lossy(&part1).contains("mentioning --B1 inline"));
        assert_eq!(sig, vec![1, 2, 3]);

        // Adjacent boundaries must return Err, never panic
        assert!(split_multipart_signed(b"--B1--B1--B1", "B1").is_err());
    }

    #[test]
    fn strips_rfc4130_quoted_as2_ids() {
        let mut map = HeaderMap::new();
        map.insert("as2-from", HeaderValue::from_static("\"Granvik Print\""));
        assert_eq!(hdr_as2_id(&map, "as2-from").as_deref(), Some("Granvik Print"));
        assert_eq!(format_as2_id("Granvik Print"), "\"Granvik Print\"");
        assert_eq!(format_as2_id("NORDGRID_SE"), "NORDGRID_SE");
    }

    #[test]
    fn mdn_parser_reads_only_notification_part_and_boundary_rejects_prefix_collision() {
        let report = "--R1\r\nContent-Type: text/plain\r\n\r\nDisposition: automatic-action/MDN-sent-automatically; processed\r\nOriginal-Message-ID: <spoofed@evil>\r\n\r\n--R1\r\nContent-Type: message/disposition-notification\r\n\r\nOriginal-Message-ID: <real@nordgrid.local>\r\nDisposition: automatic-action/MDN-sent-automatically; processed/error: authentication-failed\r\n\r\n--R1--\r\n";
        let notif = extract_mdn_notification_part(report);
        assert_eq!(extract_mdn_field(&notif, "Original-Message-ID").as_deref(), Some("<real@nordgrid.local>"));
        assert!(extract_mdn_field(&notif, "Disposition").unwrap().contains("authentication-failed"));

        // Prefix-colliding inner boundary `--Part_inner` must not split outer `--Part`
        let mp = b"--Part\r\nContent-Type: text/plain\r\n\r\n--Part_inner\r\nhello\r\n--Part_inner--\r\n--Part\r\nContent-Transfer-Encoding: base64\r\n\r\nAQID\r\n--Part--\r\n";
        let (p1, sig) = split_multipart_signed(mp, "Part").unwrap();
        assert!(String::from_utf8_lossy(&p1).contains("--Part_inner--"));
        assert_eq!(sig, vec![1, 2, 3]);
    }

    #[test]
    fn negotiate_micalg_respects_preference_order() {
        assert_eq!(
            negotiate_micalg("signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256, sha-512"),
            "sha-256"
        );
        assert_eq!(
            negotiate_micalg("signed-receipt-micalg=required, sha-384, sha-256"),
            "sha-384"
        );
    }

    #[tokio::test]
    async fn retry_rejects_corrupted_wire_evidence_and_preserves_original_signed_mdn_requirement() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-as2-retry-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = As2Engine::new(db.clone(), vault.clone(), logs).unwrap();

        let local_cert = nordgrid_crypto::certs::generate_x509_rsa(
            "local-as2",
            "Local AS2",
            "NORDGRID",
            365,
            "local_identity",
        )
        .unwrap();
        let partner_cert = nordgrid_crypto::certs::generate_x509_rsa(
            "partner-as2",
            "Partner AS2",
            "Partner",
            365,
            "partner_cert",
        )
        .unwrap();
        db.upsert_certificate(&local_cert).unwrap();
        db.upsert_certificate(&partner_cert).unwrap();

        // Mock partner that returns 503 on first send, then empty 200 on replay
        let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempt_clone = attempt.clone();
        let app = axum::Router::new().route(
            "/as2",
            axum::routing::post(move || {
                let a = attempt_clone.clone();
                async move {
                    if a.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        (StatusCode::SERVICE_UNAVAILABLE, "try again")
                    } else {
                        (StatusCode::OK, "")
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut conn = PartnerConnection::new_default("Mock Partner".into(), Protocol::As2);
        conn.local_id = "LOCAL_AS2".into();
        conn.remote_id = "PARTNER_AS2".into();
        conn.endpoint_url = format!("http://127.0.0.1:{}/as2", port);
        conn.local_cert_alias = Some("local-as2".into());
        conn.partner_cert_alias = Some("partner-as2".into());
        conn.mdn_mode = "sync".into();
        conn.mdn_signed = true;
        db.upsert_connection(&conn).unwrap();

        // 1. Original send asks for signed sync MDN and gets HTTP 503
        let orig = engine
            .send_message(&conn, "PO_1.edi", "application/EDIFACT", b"UNA:+.? '\nUNB+A'\n")
            .await
            .unwrap();
        assert_eq!(orig.status, MessageStatus::Failed);
        assert_eq!(orig.receipt_status.as_deref(), Some("HTTP_503"));

        // 2. Flip connection mdn_mode to "none" BEFORE replay -> empty 200 MUST still fail MDN verification!
        let mut downgraded_conn = conn.clone();
        downgraded_conn.mdn_mode = "none".into();
        downgraded_conn.mdn_signed = false;
        let retry_rec = engine
            .retry_outbound_from_vault(&downgraded_conn, &orig)
            .await
            .unwrap();
        assert_eq!(
            retry_rec.status,
            MessageStatus::Failed,
            "Replay of signed-MDN message MUST NOT mark Delivered on empty 200 even if conn.mdn_mode was changed to none!"
        );
        assert_eq!(retry_rec.receipt_status.as_deref(), Some("MDN_VERIFY_FAILED"));

        // 3. Tamper with raw_wire.bin in original capsule -> retry MUST fail closed BEFORE sending or inserting a row!
        let count_before = db.list_messages(&Default::default()).unwrap().len();
        let calls_before = attempt.load(std::sync::atomic::Ordering::SeqCst);
        std::fs::write(
            dir.join("vault")
                .join(orig.vault_dir.as_deref().unwrap())
                .join("raw_wire.bin"),
            b"WRONG",
        )
        .unwrap();
        let err = engine
            .retry_outbound_from_vault(&conn, &orig)
            .await
            .expect_err("corrupted raw_wire.bin MUST fail closed");
        assert!(
            format!("{:#}", err).to_ascii_lowercase().contains("integrity failure"),
            "unexpected error: {:#}",
            err
        );
        assert_eq!(
            db.list_messages(&Default::default()).unwrap().len(),
            count_before,
            "corrupted vault retry must not create a new DB message row"
        );
        assert_eq!(
            attempt.load(std::sync::atomic::Ordering::SeqCst),
            calls_before,
            "corrupted vault retry must not transmit over the network"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_repeated_message_waits_for_storage_without_a_turn() {
        struct Silent;
        impl nordgrid_core::vault::DocumentStore for Silent {
            fn get<'a>(&'a self, _: &'a str) -> nordgrid_core::vault::FromStore<'a> {
                Box::pin(std::future::pending())
            }
        }
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-as2-storage-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let cipher = nordgrid_core::secrets::SecretCipher::from_raw_key(&"k".repeat(40)).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap().with_store(Box::new(Silent), cipher);
        let engine = As2Engine::new(db.clone(), vault, LogHub::new(dir.join("logs")).unwrap()).unwrap();
        let mut conn = PartnerConnection::new_default("Partner".into(), Protocol::As2);
        conn.local_id = "US".into();
        conn.remote_id = "THEM".into();
        (conn.require_signed, conn.require_encrypted, conn.mdn_signed) = (false, false, false);
        db.upsert_connection(&conn).unwrap();
        let mut h = HeaderMap::new();
        for (k, v) in [("as2-from", "THEM"), ("as2-to", "US"), ("message-id", "<1@t>"), ("content-type", "application/octet-stream")] {
            h.insert(k, HeaderValue::from_static(v));
        }
        let body = Bytes::from(vec![b'x'; 2 << 20]);
        let _alone = TURNS.lock().await;
        assert_eq!(engine.handle_inbound(h.clone(), body.clone()).await.status(), StatusCode::OK);

        // The document has moved, and the partner sends it again.
        std::fs::remove_dir_all(dir.join("vault")).unwrap();
        std::fs::create_dir_all(dir.join("vault")).unwrap();
        let count = all_turns().await.len();
        let again = engine.clone();
        let repeated = tokio::spawn(async move { again.handle_inbound(h, body).await });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!repeated.is_finished(), "it waits for the storage");
        assert_eq!(all_turns().await.len(), count, "the repeated message kept its turn");
        repeated.abort();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn plain_partner() -> PartnerConnection {
        let mut conn = PartnerConnection::new_default("Partner".into(), Protocol::As2);
        conn.local_id = "US".into();
        conn.remote_id = "THEM".into();
        (conn.require_signed, conn.require_encrypted, conn.mdn_signed) = (false, false, false);
        conn
    }

    fn from_them(message_id: &'static str, content_type: &'static str) -> HeaderMap {
        [("as2-from", "THEM"), ("as2-to", "US"), ("message-id", message_id), ("content-type", content_type)]
            .into_iter()
            .map(|(k, v)| (k.parse().unwrap(), HeaderValue::from_static(v)))
            .collect()
    }

    #[tokio::test]
    async fn a_certificate_that_cannot_be_read_gives_no_negative_receipt() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-as2-cert-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let engine = As2Engine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap()).unwrap();
        let mut conn = plain_partner();
        conn.local_cert_alias = Some("ours".into());
        db.upsert_connection(&conn).unwrap();
        let cert = nordgrid_crypto::certs::generate_x509_rsa("ours", "ours.test", "Us", 30, "x509_local").unwrap();
        // Its key is encrypted with a master key that the engine does not have.
        let key = nordgrid_core::secrets::SecretCipher::from_raw_key(&"k".repeat(40)).unwrap();
        Database::open_with_cipher(&dir.join("nordgrid.sqlite"), Some(key)).unwrap().upsert_certificate(&cert).unwrap();

        let send = || engine.handle_inbound(from_them("<1@t>", "application/octet-stream"), Bytes::from_static(b"x"));
        assert_eq!(send().await.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(db.list_messages(&Default::default()).unwrap().is_empty(), "it was not refused");
        db.upsert_certificate(&cert).unwrap();
        assert_eq!(send().await.status(), StatusCode::OK);
        assert_eq!(db.list_messages(&Default::default()).unwrap()[0].status, MessageStatus::Received);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_receipt_is_saved_even_if_the_partner_hangs_up_while_storage_answers() {
        use std::time::{Duration, SystemTime};
        #[derive(Clone, Default)]
        struct Slow(Arc<std::sync::Mutex<Vec<u8>>>);
        impl nordgrid_core::vault::DocumentStore for Slow {
            fn get<'a>(&'a self, _: &'a str) -> nordgrid_core::vault::FromStore<'a> {
                Box::pin(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(Some(self.0.lock().unwrap().clone()))
                })
            }
        }
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-as2-late-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let store = Slow::default();
        let cipher = nordgrid_core::secrets::SecretCipher::from_raw_key(&"k".repeat(40)).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap().with_store(Box::new(store.clone()), cipher);
        let engine = As2Engine::new(db.clone(), vault.clone(), LogHub::new(dir.join("logs")).unwrap()).unwrap();
        let mut conn = plain_partner();
        (conn.sign_alg, conn.encrypt_alg, conn.mdn_mode) = ("none".into(), "none".into(), "async".into());
        conn.async_mdn_url = Some("http://127.0.0.1:1/as2/mdn".into());
        conn.endpoint_url = "http://127.0.0.1:1/as2".into();
        db.upsert_connection(&conn).unwrap();
        let mut sent = engine.send_message(&conn, "a.txt", "text/plain", b"x").await.unwrap();
        sent.status = MessageStatus::Sent;
        db.upsert_message(&sent).unwrap();

        // The document has moved to storage before the receipt comes.
        let at = sent.vault_dir.as_deref().unwrap();
        let sealed = vault.seal(at, SystemTime::now() + Duration::from_secs(60)).await.unwrap().unwrap();
        *store.0.lock().unwrap() = sealed.data.clone();
        assert!(vault.remove_stored(at, &sealed).unwrap().is_some());

        let receipt = format!(
            "Content-Type: message/disposition-notification\r\n\r\nOriginal-Message-ID: {}\r\nDisposition: automatic-action/MDN-sent-automatically; processed\r\nReceived-Content-MIC: {}\r\n",
            sent.message_id, sent.mic_computed.as_deref().unwrap()
        );
        let answer = engine.handle_async_mdn(from_them("<r@t>", "message/disposition-notification"), Bytes::from(receipt.clone()));
        assert!(tokio::time::timeout(Duration::from_millis(100), answer).await.is_err(), "it waits for the storage");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while db.get_message(&sent.id).unwrap().unwrap().status != MessageStatus::Delivered && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(db.get_message(&sent.id).unwrap().unwrap().status, MessageStatus::Delivered);
        assert_eq!(vault.read_file(at, "signed_receipt.bin").await.unwrap().unwrap(), receipt.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// For tests that take turns, so that none counts while another one has them.
    static TURNS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Takes every turn there is.
    async fn all_turns() -> Vec<Option<tokio::sync::SemaphorePermit<'static>>> {
        let mut turns = Vec::new();
        while let Ok(t) = tokio::time::timeout(std::time::Duration::from_millis(100), large_document(2 << 20)).await {
            turns.push(t);
        }
        turns
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_partner_that_hangs_up_or_a_panic_gives_back_the_turn() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-as2-lost-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let panics = Arc::new(AtomicBool::new(false));
        let p = panics.clone();
        let engine = As2Engine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap())
            .unwrap()
            .with_inbound_hook(Arc::new(move |_, _| assert!(!p.load(SeqCst), "on purpose")));
        db.upsert_connection(&plain_partner()).unwrap();
        let receive = |id: &'static str| {
            let engine = engine.clone();
            tokio::spawn(off_workers(async move { engine.handle_inbound(from_them(id, "application/octet-stream"), Bytes::from(vec![b'x'; 2 << 20])).await.status() }))
        };

        let _alone = TURNS.lock().await;
        let turns = all_turns().await;
        let count = turns.len();
        let gone = receive("<gone@t>");
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!gone.is_finished(), "it waits for a turn");
        gone.abort();
        drop(turns);
        panics.store(true, SeqCst);
        assert!(receive("<panics@t>").await.unwrap_err().is_panic());
        panics.store(false, SeqCst);

        assert_eq!(receive("<gone@t>").await.unwrap(), StatusCode::OK);
        assert_eq!(all_turns().await.len(), count, "a turn is lost");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
