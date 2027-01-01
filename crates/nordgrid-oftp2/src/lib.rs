use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use nordgrid_core::db::{CertificateUnreadable, Database};
use nordgrid_core::edi::{generate_edifact_contrl, summarize};
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::{
    Direction, FaultProfile, InboundHook, MessageRecord, MessageStatus, PartnerConnection, Protocol,
};
use nordgrid_core::offload::{large_document, off_workers};
use nordgrid_core::places::{PartnerPlaces, Refused, Visit, closed_by_partner};
use nordgrid_core::vault::{WormVault, sha256_hex};
use nordgrid_crypto::smime::{
    cms_decompress_zlib, cms_decrypt_rsa, cms_encrypt_rsa, cms_sign_embedded, cms_verify_detached,
    cms_verify_embedded, is_cms_compressed_data, is_cms_enveloped_data, is_cms_signed_data,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

mod receipts;
use receipts::{HeldReceipts, SessionReceipts};

static OFTP2_TIME_SEQ: AtomicU16 = AtomicU16::new(1);

fn next_oftp2_time_str(now: chrono::DateTime<Utc>) -> String {
    let seq = (OFTP2_TIME_SEQ.fetch_add(1, Ordering::Relaxed) % 9999) + 1;
    format!("{}{:04}", now.format("%H%M%S"), seq)
}

/// RFC 5024 OFTP2 (Odette File Transfer Protocol 2.0) Stream Transmission Buffer (STB) framing (§6.2):
/// 4-byte header: [0x10 (version 1, flags 0), total_len_be_24bit] + ODETTE command bytes.
const STB_VERSION_FLAG: u8 = 0x10;
const MAX_OFTP2_FRAME: usize = 8 * 1024 * 1024; // 8 MiB per-frame cap
const MAX_OFTP2_PAYLOAD: usize = 64 * 1024 * 1024; // 64 MiB total payload cap (DoS guard)
/// DATA frames are sent together in writes of at least this size (one full TLS record). Partners may ask for
/// frames down to 128 bytes, which would otherwise be a packet each.
const OFTP2_DATA_WRITE: usize = 16 * 1024;
const DEFAULT_OFTP2_SDEB: usize = 65536; // RFC 5024 max 5-digit Data Exchange Buffer size (<= 99999)
const DEFAULT_OFTP2_CREDIT: usize = 99;
const OFTP2_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// On shutdown, a session in which the partner has not sent its first command yet is ended once the partner
/// has been silent this long. That is several round trips, also over satellite.
const SHUTDOWN_QUIET: Duration = Duration::from_secs(2);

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
pub struct Oftp2Engine {
    pub db: Database,
    pub vault: WormVault,
    pub logs: LogHub,
    /// When true, strictly enforces asymmetric key & SSID separation (no loopback fallback).
    pub strict_asymmetric: bool,
    /// Optional fault-injection profile (used by sandbox Virtual Counterparty).
    pub faults: Arc<RwLock<FaultProfile>>,
    /// Optional callback fired after an inbound OFTP2 dataset is verified and WORM-committed.
    pub inbound_hook: Option<InboundHook>,
    /// When true, commits inbound `messages` and Corner-4 delivery jobs in one atomic SQLite transaction.
    pub transactional_corner4: bool,
    pub places: PartnerPlaces,
    /// When true, inbound connections never use TLS, so the partner is greeted at once instead of after the TLS peek.
    pub plaintext_only: bool,
    held_receipts: Arc<HeldReceipts>,
}

impl Oftp2Engine {
    pub fn new(db: Database, vault: WormVault, logs: LogHub) -> Self {
        Self {
            db,
            vault,
            logs,
            strict_asymmetric: false,
            faults: Arc::new(RwLock::new(FaultProfile::default())),
            inbound_hook: None,
            transactional_corner4: false,
            places: PartnerPlaces::default(),
            plaintext_only: false,
            held_receipts: Arc::default(),
        }
    }

    pub fn with_strict_asymmetric(mut self, strict: bool) -> Self {
        self.strict_asymmetric = strict;
        self
    }

    pub fn with_faults(mut self, faults: Arc<RwLock<FaultProfile>>) -> Self {
        self.faults = faults;
        self
    }

    pub fn with_inbound_hook(mut self, hook: InboundHook) -> Self {
        self.inbound_hook = Some(hook);
        self
    }

    pub fn with_transactional_corner4(mut self, enabled: bool) -> Self {
        self.transactional_corner4 = enabled;
        self
    }

    pub fn with_plaintext_only(mut self, enabled: bool) -> Self {
        self.plaintext_only = enabled;
        self
    }

    /// Start live RFC 5024 OFTP2 TCP listener (port 6619 by default).
    pub async fn start_server(self: Arc<Self>, bind_addr: &str) -> Result<()> {
        let (_tx, rx) = watch::channel(false);
        self.start_server_with_shutdown(bind_addr, rx).await
    }

    pub async fn start_server_with_shutdown(
        self: Arc<Self>,
        bind_addr: &str,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("bind OFTP2 listener on {}", bind_addr))?;
        self.start_server_bound_with_shutdown(listener, shutdown_rx).await
    }

    /// Serves OFTP2 over a pre-bound `TcpListener` (enables deterministic ephemeral port allocation for per-customer sandboxes).
    pub async fn start_server_bound(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let (_tx, rx) = watch::channel(false);
        self.start_server_bound_with_shutdown(listener, rx).await
    }

    pub async fn start_server_bound_with_shutdown(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let addr = listener.local_addr().context("read bound OFTP2 local_addr")?;
        self.logs.info(
            "OFTP2",
            "nordgrid_oftp2::server",
            None,
            format!("RFC 5024 OFTP2 server listening on {}", addr),
        );
        let mut active_sessions: JoinSet<()> = JoinSet::new();
        loop {
            while active_sessions.try_join_next().is_some() {}
            let accept_res = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        self.logs.info(
                            "OFTP2",
                            "nordgrid_oftp2::server",
                            None,
                            format!("OFTP2 server on {} draining {} active session(s) on shutdown", addr, active_sessions.len()),
                        );
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };
            let (stream, peer) = match accept_res {
                Ok(conn) => conn,
                Err(e) => {
                    self.logs.warn("OFTP2", "nordgrid_oftp2::server", None, format!("OFTP2 accept error (continuing): {}", e));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let eng = self.clone();
            let stop = shutdown_rx.clone();
            active_sessions.spawn(off_workers(async move {
                if let Err(e) = eng.handle_tcp_connection(stream, peer.to_string(), stop).await {
                    eng.logs.warn("OFTP2", "nordgrid_oftp2::server", None, format!("OFTP2 session {} ended with error: {}", peer, e));
                }
            }));
        }
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while active_sessions.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }

    async fn handle_tcp_connection(
        &self,
        stream: TcpStream,
        peer: String,
        stop: watch::Receiver<bool>,
    ) -> Result<()> {
        let connected = Instant::now();
        let oftp_conns: Vec<PartnerConnection> = self
            .db
            .list_connections()
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.enabled && c.protocol == Protocol::Oftp2)
            .collect();
        let any_tls = oftp_conns.iter().any(|c| c.oftp2_use_tls);
        let force_tls =
            self.strict_asymmetric && !oftp_conns.is_empty() && oftp_conns.iter().all(|c| c.oftp2_use_tls);

        let is_tls_client = if self.plaintext_only {
            // Close before the greeting, so that no partner sends its password in plaintext for nothing.
            if oftp_conns.iter().all(|c| c.oftp2_use_tls) {
                bail!("OFTP2 plaintext connection refused: no enabled partner uses plaintext");
            }
            false
        } else if force_tls {
            true
        } else {
            // Auto-detect TLS ClientHello (0x16 0x03) on RFC 5024 port 6619 while still serving plaintext loopback/sandbox peers.
            // Use a 2000ms peek window whenever any TLS partner is configured so WAN RTT/JVM TLS init never falls through to plaintext!
            let peek_ms = if any_tls { 2000 } else { 250 };
            let mut first2 = [0u8; 2];
            let deadline = tokio::time::Instant::now() + Duration::from_millis(peek_ms);
            let mut detected = false;
            while tokio::time::Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(rem, stream.peek(&mut first2)).await {
                    Ok(Ok(n)) if n >= 2 => {
                        detected = first2[0] == 0x16 && first2[1] == 0x03;
                        break;
                    }
                    Ok(Ok(1)) => {
                        if first2[0] != 0x16 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    _ => break,
                }
            }
            detected
        };

        if is_tls_client {
            let acceptor = self.build_tls_acceptor()?;
            let tls_stream = tokio::select! {
                res = tokio::time::timeout(OFTP2_IO_TIMEOUT, acceptor.accept(stream)) => {
                    res.map_err(|_| anyhow!("OFTP2 TLS handshake timed out"))??
                }
                _ = quiet_at_shutdown(stop.clone(), connected) => return Ok(()),
            };
            self.handle_session(tls_stream, peer, true, stop).await
        } else {
            self.handle_session(stream, peer, false, stop).await
        }
    }

    fn build_tls_acceptor(&self) -> Result<TlsAcceptor> {
        // Prefer certificate explicitly assigned to an enabled OFTP2 connection, then fall back to any x509_local cert.
        let preferred_alias = self
            .db
            .list_connections()?
            .into_iter()
            .find(|c| c.enabled && c.protocol == Protocol::Oftp2 && c.local_cert_alias.is_some())
            .and_then(|c| c.local_cert_alias);
        let preferred = match preferred_alias {
            Some(a) => self.db.get_certificate_by_alias(&a)?.filter(|c| c.pem_key.is_some()),
            None => None,
        };
        let local_cert = match preferred {
            Some(c) => Some(c),
            None => self.db.list_certificates()?.into_iter().find(|c| c.kind == "x509_local" && c.pem_key.is_some()),
        }
            .ok_or_else(|| anyhow!("no local x509_local certificate with private key available for OFTP2 TLS"))?;
        let cert_der = CertificateDer::from_pem_slice(local_cert.pem_cert.as_bytes())
            .map_err(|e| anyhow!("parse OFTP2 TLS cert PEM: {}", e))?;
        let key_der = PrivateKeyDer::from_pem_slice(local_cert.pem_key.as_deref().unwrap_or("").as_bytes())
            .map_err(|e| anyhow!("parse OFTP2 TLS private key PEM: {}", e))?;
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("init OFTP2 TLS protocol versions: {}", e))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| anyhow!("build OFTP2 TLS ServerConfig: {}", e))?;
        Ok(TlsAcceptor::from(Arc::new(cfg)))
    }

    fn build_tls_connector(&self, conn: &PartnerConnection) -> Result<TlsConnector> {
        let mut roots = rustls::RootCertStore::empty();
        // Load OS / container system CA bundle so partners with public/CA-signed TLS certs verify cleanly!
        for ca_path in [
            "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Alpine
            "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL / Fedora / Amazon Linux
            "/etc/ssl/cert.pem",                  // macOS / BSD
        ] {
            if let Ok(iter) = CertificateDer::pem_file_iter(ca_path) {
                for cert_res in iter.flatten() {
                    let _ = roots.add(cert_res);
                }
                break;
            }
        }
        // Also trust explicitly pinned self-signed partner / fallback CA certs from the vault
        if let Some(ref alias) = conn.partner_cert_alias {
            if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                if let Ok(der) = CertificateDer::from_pem_slice(c.pem_cert.as_bytes()) {
                    let _ = roots.add(der);
                }
            }
        }
        if let Some(ref alias) = conn.partner_fallback_cert_alias {
            if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                if let Ok(der) = CertificateDer::from_pem_slice(c.pem_cert.as_bytes()) {
                    let _ = roots.add(der);
                }
            }
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("init OFTP2 client TLS protocol versions: {}", e))?
            .with_root_certificates(roots);
        // Odette OP08 §2.4: present our local TLS client certificate when configured (supports mTLS partners)
        let client_cert = match conn.local_cert_alias.as_deref() {
            Some(a) => self.db.get_certificate_by_alias(a)?,
            None => None,
        };
        let client_auth_pair = client_cert
            .and_then(|c| {
                let key_pem = c.pem_key.as_deref()?;
                let cert_der = CertificateDer::from_pem_slice(c.pem_cert.as_bytes()).ok()?;
                let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).ok()?;
                Some((vec![cert_der], key_der))
            });
        let cfg = match client_auth_pair {
            Some((certs, key)) => builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| anyhow!("build OFTP2 mTLS ClientConfig: {}", e))?,
            None => builder.with_no_client_auth(),
        };
        Ok(TlsConnector::from(Arc::new(cfg)))
    }

    async fn handle_session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        peer: String,
        is_tls: bool,
        stop: watch::Receiver<bool>,
    ) -> Result<()> {
        // 1. Send SSRM (Start Session Ready Message — RFC 5024 §5.3.1, exact 19 octets)
        write_frame(&mut stream, b"IODETTE FTP READY \r").await?;

        // 2. Receive Client SSID (RFC 5024 §5.3.2)
        let Some(client_ssid_raw) = read_frame_unless_shutdown(&mut stream, &stop).await? else {
            return Ok(());
        };
        let client_ssid = parse_ssid(&client_ssid_raw)?;
        self.logs.info(
            "OFTP2",
            "nordgrid_oftp2::server",
            None,
            format!(
                "OFTP2 SSID handshake from {} (SSID='{}' Level={} SDEB={} Credit={} TLS={})",
                peer, client_ssid.code, client_ssid.level, client_ssid.sdeb, client_ssid.credit, is_tls
            ),
        );

        let conn = match self.find_oftp2_conn(&client_ssid.code)? {
            Some(c) => c,
            None => {
                // RFC 5024 §5.3.16 ESID '03' = User code not known
                let _ = write_frame(&mut stream, &build_esid("03", "Unknown SSID")).await;
                bail!("unknown OFTP2 SSID '{}'", client_ssid.code);
            }
        };

        if conn.oftp2_use_tls && !is_tls {
            let _ = write_frame(&mut stream, &build_esid("04", "TLS required")).await;
            bail!("OFTP2 plaintext connection rejected for '{}' (oftp2_use_tls=true)", conn.name);
        }

        let fault = self.faults.read().map(|f| f.clone()).unwrap_or_default();
        if fault.oftp2_reject_auth {
            self.logs.warn("OFTP2", "nordgrid_oftp2::fault", None, format!("FAULT INJECTION: rejecting OFTP2 SSID '{}' with ESID 04", client_ssid.code));
            write_frame(&mut stream, &build_esid("04", "Simulated auth rejection")).await?;
            bail!("FAULT INJECTION: simulated OFTP2 ESID F04 auth rejection");
        }

        let expected_wire = conn
            .oftp2_password
            .as_deref()
            .map(|p| ascii_trunc(p.trim(), 8))
            .unwrap_or_default();
        if expected_wire.is_empty() {
            let _ = write_frame(
                &mut stream,
                &build_esid("04", "Password authentication required"),
            )
            .await;
            bail!(
                "OFTP2 connection '{}' has no password. Set the session password that you agreed with the partner",
                conn.name
            );
        }
        if !ct_eq_str(&expected_wire, &client_ssid.password) {
            write_frame(&mut stream, &build_esid("04", "Invalid password")).await?;
            bail!("OFTP2 SSID password mismatch for '{}'", client_ssid.code);
        }

        // 3. Send Server SSID (negotiating SDEB & credit within our limits)
        let local_ssid = conn.oftp2_local_ssid.as_deref().unwrap_or("O0013NORDGRID001");
        let eff_sdeb = client_ssid.sdeb.clamp(128, DEFAULT_OFTP2_SDEB);
        let eff_credit = client_ssid.credit.clamp(1, DEFAULT_OFTP2_CREDIT);
        let server_ssid = build_ssid(
            local_ssid,
            conn.oftp2_password.as_deref().unwrap_or_default(),
            eff_sdeb,
            eff_credit,
        );
        write_frame(&mut stream, &server_ssid).await?;

        // 4. Multi-file & async EERP/NERP session loop (RFC 5024 §5.2)
        let mut files_handled: usize = 0;
        // Only a partner that has not sent any command can be cut off by a shutdown: after that it may be between
        // two files or about to collect its EERP.
        let Some(first_cmd) = read_frame_unless_shutdown(&mut stream, &stop).await? else {
            return Ok(());
        };
        let mut first_cmd = Some(first_cmd);
        let receipts = SessionReceipts::new(self.held_receipts.clone(), &conn.id);
        loop {
            let cmd_frame = match first_cmd.take() {
                Some(f) => f,
                None => match read_frame(&mut stream).await {
                    Ok(f) => f,
                    Err(_) if files_handled > 0 => break, // Peer closed cleanly after finishing transfers
                    Err(e) => return Err(e),
                },
            };
            if cmd_frame.is_empty() {
                bail!("empty OFTP2 command frame");
            }
            match cmd_frame[0] {
                b'F' => {
                    // ESID — partner ended session cleanly
                    break;
                }
                b'R' => {
                    // CD — partner handed over speaker role: drain ALL unacknowledged EERPs (`EERP_PENDING_RTR`)
                    // in successive batches (so >64 queued EERPs flush cleanly in a single CD turn!) per RFC 5024 §4.3.6.
                    // Mark each acknowledged ONLY after receiving RTR ('P')!
                    // Receipts that another live session is about to send are left to it. Before handing the turn
                    // back, wait for them: if that session is cut or frozen, they are sent here after all.
                    let mut flushed = 0usize;
                    let mut peer_alive = true;
                    let mut waiting_for: Option<Vec<String>> = None;
                    for _batch in 0..64 {
                        let mut held = receipts.held_by_others();
                        let Ok(pending) = self.db.list_pending_oftp2_eerps(&conn.id, &held) else {
                            break;
                        };
                        let mut batch_progressed = false;
                        for p in pending {
                            let Some(ref vdir) = p.vault_dir else { continue };
                            let Ok(Some(eerp_bytes)) = self.vault.read_file(vdir, "signed_receipt.bin").await else {
                                continue;
                            };
                            if !receipts.take(&p.id) {
                                held.push(p.id);
                                continue;
                            }
                            // Another session may have sent it since the list was read. Then read the list again.
                            let sent = self.db.get_message(&p.id).is_ok_and(|m| {
                                m.is_none_or(|m| m.receipt_status.as_deref() != Some("EERP_PENDING_RTR"))
                            });
                            if sent {
                                receipts.release(&p.id);
                                batch_progressed = true;
                                continue;
                            }
                            if write_frame(&mut stream, &eerp_bytes).await.is_err() {
                                peer_alive = false;
                                break;
                            }
                            match read_frame(&mut stream).await {
                                Ok(r) if r.first() == Some(&b'P') => {
                                    receipts.answered(&p.id);
                                    let signed = p
                                        .metadata
                                        .get("eerp_signed")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(true);
                                    let st = if signed { "EERP_SIGNED_SENT" } else { "EERP_SENT" };
                                    if self.db.mark_inbound_eerp_acknowledged(&p.id, st).is_ok() {
                                        flushed += 1;
                                        batch_progressed = true;
                                    }
                                    receipts.release(&p.id);
                                }
                                _ => {
                                    peer_alive = false;
                                    break;
                                }
                            }
                        }
                        if !peer_alive {
                            break;
                        }
                        if !batch_progressed {
                            receipts.release_all();
                            let ids = waiting_for.get_or_insert_with(|| held.clone());
                            if !held.iter().any(|id| ids.contains(id)) {
                                break;
                            }
                            receipts.wait_for_others(ids).await;
                        }
                    }
                    if peer_alive && (files_handled > 0 || flushed > 0) {
                        // Hand speaker role back via CD ('R') so multi-file clients can send more files or close cleanly with ESID 00
                        if write_frame(&mut stream, b"R").await.is_err() {
                            break;
                        }
                        continue;
                    }
                    let _ = write_frame(&mut stream, &build_esid("00", "")).await;
                    break;
                }
                b'E' => {
                    // Unsolicited inbound Async EERP for a previously sent outbound dataset
                    self.handle_inbound_async_eerp(&conn, &cmd_frame).await?;
                    write_frame(&mut stream, b"P").await?; // RTR
                    files_handled += 1;
                }
                b'N' => {
                    // Unsolicited inbound Async NERP (negative receipt)
                    self.handle_inbound_async_nerp(&conn, &cmd_frame).await?;
                    write_frame(&mut stream, b"P").await?; // RTR
                    files_handled += 1;
                }
                b'H' => {
                    // The turn will not come soon, so any session may send the receipts of the files so far.
                    receipts.release_all();
                    self.handle_inbound_sfid(
                        &mut stream,
                        &conn,
                        &client_ssid,
                        &peer,
                        &cmd_frame,
                        eff_credit,
                        &fault,
                        &receipts,
                    )
                    .await?;
                    files_handled += 1;
                }
                other => {
                    let _ = write_frame(&mut stream, &build_esid("05", "Unexpected command")).await;
                    bail!("unexpected OFTP2 session command byte 0x{:02x}", other);
                }
            }
        }
        Ok(())
    }

    fn decrypt_cms_with_local_keys(&self, conn: &PartnerConnection, data: &[u8]) -> Result<(Vec<u8>, String)> {
        let decrypt_aliases: Vec<&Option<String>> = if self.strict_asymmetric {
            vec![&conn.local_cert_alias]
        } else {
            vec![&conn.local_cert_alias, &conn.partner_cert_alias]
        };
        let mut last_err = anyhow!("no local private key available for OFTP2 CMS decryption");
        for alias_opt in decrypt_aliases {
            if let Some(alias) = alias_opt {
                if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                    if let Some(k) = c.pem_key {
                        match cms_decrypt_rsa(data, &k) {
                            Ok(res) => return Ok(res),
                            Err(e) => last_err = e,
                        }
                    }
                }
            }
        }
        Err(last_err)
    }

    fn verify_embedded_cms_with_partner_certs(&self, conn: &PartnerConnection, data: &[u8]) -> Result<(Vec<u8>, String)> {
        let verify_aliases: Vec<&Option<String>> = if self.strict_asymmetric {
            vec![&conn.partner_cert_alias, &conn.partner_fallback_cert_alias]
        } else {
            vec![&conn.partner_cert_alias, &conn.partner_fallback_cert_alias, &conn.local_cert_alias]
        };
        let mut last_err = anyhow!("no trusted partner certificate available for OFTP2 CMS signature verification");
        for alias_opt in verify_aliases {
            if let Some(alias) = alias_opt {
                if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                    match cms_verify_embedded(data, &c.pem_cert) {
                        Ok(res) => return Ok(res),
                        Err(e) => last_err = e,
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Verifies an RFC 5024 §5.3.13 EERP CMS signature against `expected_sign_input`.
    /// Supports both RFC 5024-required embedded SignedData (confirming encapsulated bytes match)
    /// and detached SignedData for legacy peer interoperability.
    fn verify_eerp_signature(&self, conn: &PartnerConnection, expected_sign_input: &[u8], sig_der: &[u8]) -> Result<bool> {
        let verify_aliases: Vec<&Option<String>> = if self.strict_asymmetric {
            vec![&conn.partner_cert_alias, &conn.partner_fallback_cert_alias]
        } else {
            vec![&conn.partner_cert_alias, &conn.partner_fallback_cert_alias, &conn.local_cert_alias]
        };
        for alias_opt in verify_aliases {
            if let Some(alias) = alias_opt {
                if let Some(c) = self.db.get_certificate_by_alias(alias)? {
                    if let Ok((embedded_data, _)) = cms_verify_embedded(sig_der, &c.pem_cert) {
                        if embedded_data == expected_sign_input {
                            return Ok(true);
                        }
                    } else if cms_verify_detached(expected_sign_input, sig_der, &c.pem_cert).is_ok() {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    async fn handle_inbound_async_eerp(&self, conn: &PartnerConnection, eerp_raw: &[u8]) -> Result<()> {
        let eerp = parse_eerp(eerp_raw)?;
        let message_id = format!("oftp2-{}-{}-{}", eerp.dsn, eerp.date, eerp.time);
        let candidates = self.db.find_outbound_messages_by_message_id(Protocol::Oftp2, &message_id)?;
        if candidates.is_empty() {
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("Inbound async EERP references unknown outbound OFTP2 message '{}'", message_id),
            );
            return Ok(());
        }
        // RFC 5024 §5.3.13: EERPDEST = Virtual File Originator (record.sender_id), EERPORIG = Final Recipient (record.receiver_id)
        let matching: Vec<MessageRecord> = candidates
            .into_iter()
            .filter(|r| {
                r.connection_id.as_deref() == Some(conn.id.as_str())
                    && eerp.dest == ascii_trunc(&r.sender_id, 25)
                    && eerp.orig == ascii_trunc(&r.receiver_id, 25)
            })
            .collect();
        if matching.is_empty() {
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("SECURITY: rejected cross-partner async EERP from '{}' (connection/SSID mismatch)", conn.name),
            );
            return Ok(());
        }
        if matching.iter().any(|r| r.status == MessageStatus::Delivered) {
            return Ok(());
        }
        let got_hash_hex = hex::encode(&eerp.file_hash);
        // Filter to ELIGIBLE non-superseded rows FIRST so a newer failed/superseded retry row
        // (e.g. DUPLICATE_RETRY_SFNA_13) can NEVER shadow an earlier timed-out or SENT row!
        let eligible: Vec<&MessageRecord> = matching
            .iter()
            .filter(|r| {
                r.receipt_type.as_deref() != Some("RETRY_SUPERSEDED")
                    && (matches!(r.status, MessageStatus::Sent | MessageStatus::Pending)
                        || (r.status == MessageStatus::Failed
                            && matches!(
                                r.receipt_status.as_deref(),
                                Some("ASYNC_EERP_TIMEOUT")
                                    | Some("INTERRUPTED_ON_SHUTDOWN")
                                    | Some("OFTP2_ERROR")
                            )))
            })
            .collect();
        let Some(&first_eligible) = eligible.first() else {
            return Ok(());
        };
        // Prefer an eligible attempt whose wire_sha256 matches the EERP hash
        let mut record = eligible
            .iter()
            .find(|r| {
                r.metadata
                    .get("wire_sha256")
                    .and_then(|v| v.as_str())
                    == Some(got_hash_hex.as_str())
            })
            .copied()
            .unwrap_or(first_eligible)
            .clone();
        let verified_sig = if !eerp.signature.is_empty() {
            let sign_input = eerp_signed_input(
                &eerp.dsn_raw,
                &eerp.date_raw,
                &eerp.time_raw,
                &eerp.dest_raw,
                &eerp.orig_raw,
                &eerp.file_hash,
            );
            self.verify_eerp_signature(conn, &sign_input, &eerp.signature)?
        } else {
            false
        };

        // RFC 5024 §5.3.13: EERPHSH is hash of transmitted file (wire_sha256); empty when unsigned EERP.
        // Honor the original envelope's `OFTP2-Sign-EERP` requirement so toggling `conn.oftp2_sign_eerp`
        // while an async EERP is in flight can NEVER downgrade a signed-EERP transfer to unsigned!
        let require_signed = match record.headers.get("OFTP2-Sign-EERP").map(|s| s.trim()) {
            Some(v) if v.eq_ignore_ascii_case("Y") => true,
            Some(v) if v.eq_ignore_ascii_case("N") => false,
            _ => conn.oftp2_sign_eerp,
        };
        let expected_wire_hex = record
            .metadata
            .get("wire_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or(&record.payload_sha256);
        let hash_ok = if !require_signed && eerp.signature.is_empty() && eerp.file_hash.is_empty() {
            true
        } else {
            got_hash_hex == expected_wire_hex
        };
        if !hash_ok || (require_signed && !verified_sig) {
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                "Rejected unverified/mismatched inbound async EERP",
            );
            return Ok(());
        }
        if let Some(ref vdir) = record.vault_dir {
            self.vault.update_receipt(vdir, eerp_raw).await?;
        }
        record.status = MessageStatus::Delivered;
        if !eerp.file_hash.is_empty() {
            record.mic_received = Some(format!("{}, sha-256", got_hash_hex));
        }
        record.receipt_status = Some(if verified_sig {
            "EERP_ASYNC_CMS_VERIFIED"
        } else if eerp.file_hash.is_empty() {
            "EERP_ASYNC_UNSIGNED"
        } else {
            "EERP_ASYNC_HASH_VERIFIED"
        }
        .into());
        record.error_message = None;
        record.updated_at = Utc::now();
        self.db.save_message(&record, "DELIVERED", "Inbound async OFTP2 EERP verified")?;
        // Supersede any other non-delivered sibling retry rows for this message_id
        for sib in &matching {
            if sib.id != record.id && sib.status != MessageStatus::Delivered {
                let _ = self.db.mark_message_superseded(
                    &sib.id,
                    &record.id,
                    &format!("SUPERSEDED_BY_ASYNC_EERP ({})", record.id),
                );
            }
        }
        Ok(())
    }

    async fn handle_inbound_async_nerp(&self, conn: &PartnerConnection, nerp_raw: &[u8]) -> Result<()> {
        let reason = format_nerp_reason(nerp_raw);
        // RFC 5024 §5.3.14 exact NERP offsets:
        // 0:CMD(1) 1:DSN(26) 27:RSV1(6) 33:DATE(8) 41:TIME(10) 51:DEST(25) 76:ORIG(25) 101:CREA(25) 126:REAS(2) 128:REASL(3)
        if nerp_raw.len() < 101 {
            return Ok(());
        }
        let dsn = String::from_utf8_lossy(&nerp_raw[1..27]).trim().to_string();
        let date = String::from_utf8_lossy(&nerp_raw[33..41]).trim().to_string();
        let time = String::from_utf8_lossy(&nerp_raw[41..51]).trim().to_string();
        let dest = String::from_utf8_lossy(&nerp_raw[51..76]).trim().to_string();
        let orig = String::from_utf8_lossy(&nerp_raw[76..101]).trim().to_string();
        let message_id = format!("oftp2-{}-{}-{}", dsn, date, time);
        let candidates = self.db.find_outbound_messages_by_message_id(Protocol::Oftp2, &message_id)?;
        if candidates.is_empty() {
            return Ok(());
        }
        // RFC 5024 §5.3.14: NERPDEST = Virtual File Originator (record.sender_id), NERPORIG = Final Recipient (record.receiver_id)
        let matching: Vec<MessageRecord> = candidates
            .into_iter()
            .filter(|r| {
                r.connection_id.as_deref() == Some(conn.id.as_str())
                    && dest == ascii_trunc(&r.sender_id, 25)
                    && orig == ascii_trunc(&r.receiver_id, 25)
            })
            .collect();
        if matching.is_empty() {
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("SECURITY: rejected cross-partner async NERP from '{}'", conn.name),
            );
            return Ok(());
        }
        // Immutable delivered records cannot be downgraded; pick highest-priority eligible non-superseded row
        if matching.iter().any(|r| r.status == MessageStatus::Delivered) {
            return Ok(());
        }
        let Some(mut record) = matching
            .iter()
            .find(|r| {
                r.receipt_type.as_deref() != Some("RETRY_SUPERSEDED")
                    && (matches!(r.status, MessageStatus::Sent | MessageStatus::Pending)
                        || (r.status == MessageStatus::Failed
                            && matches!(
                                r.receipt_status.as_deref(),
                                Some("ASYNC_EERP_TIMEOUT") | Some("INTERRUPTED_ON_SHUTDOWN") | Some("OFTP2_ERROR")
                            )))
            })
            .cloned()
        else {
            return Ok(());
        };
        if let Some(ref vdir) = record.vault_dir {
            self.vault.update_receipt(vdir, nerp_raw).await?;
        }
        record.status = MessageStatus::Failed;
        record.receipt_status = Some("NERP_RECEIVED".into());
        record.error_message = Some(reason.clone());
        record.updated_at = Utc::now();
        self.db.save_message(&record, "FAILED", format!("Partner async NERP: {}", reason))?;
        // Supersede any other non-delivered, non-NERP sibling retry rows for this message_id
        for sib in &matching {
            if sib.id != record.id
                && sib.status != MessageStatus::Delivered
                && sib.receipt_status.as_deref() != Some("NERP_RECEIVED")
            {
                let _ = self.db.mark_message_superseded(
                    &sib.id,
                    &record.id,
                    &format!("SUPERSEDED_BY_ASYNC_NERP ({})", record.id),
                );
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_inbound_sfid<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        conn: &PartnerConnection,
        client_ssid: &ParsedSsid,
        peer: &str,
        sfid_raw: &[u8],
        eff_credit: usize,
        fault: &FaultProfile,
        receipts: &SessionReceipts,
    ) -> Result<()> {
        let sfid = parse_sfid(sfid_raw)?;
        let env_id = Uuid::now_v7().to_string();
        let message_id = format!("oftp2-{}-{}-{}", sfid.dsn, sfid.date, sfid.time);
        // Scope dedup key by (orig, dest, dsn, date, time) so different trading partners cannot collide
        let dedup_key = format!("oftp2:{}:{}:{}:{}:{}", sfid.orig, sfid.dest, sfid.dsn, sfid.date, sfid.time);

        // Validate SFID virtual-file origin & destination against the authenticated partnership BEFORE claiming dedup!
        // In production (`strict_asymmetric`), BOTH configured SSIDs are mandatory (fail-closed).
        // In non-strict loopback demo mode, also permit local/remote self-loopback SSIDs.
        let expected_orig = conn
            .oftp2_remote_ssid
            .as_deref()
            .map(|s| ascii_trunc(s.trim(), 25))
            .filter(|s| !s.is_empty());
        let expected_dest = conn
            .oftp2_local_ssid
            .as_deref()
            .map(|s| ascii_trunc(s.trim(), 25))
            .filter(|s| !s.is_empty());
        match expected_orig {
            Some(ref exp) => {
                let loopback_ok = !self.strict_asymmetric
                    && expected_dest.as_deref() == Some(sfid.orig.as_str());
                if sfid.orig != *exp && !loopback_ok {
                    self.logs.warn(
                        "OFTP2",
                        "nordgrid_oftp2::server",
                        Some(&message_id),
                        format!("OFTP2 SFID origin '{}' does not match partnership remote SSID '{}' — SFNA 03", sfid.orig, exp),
                    );
                    write_frame(stream, &build_sfna("03", false, "Invalid origin SSID")).await?;
                    return Ok(());
                }
            }
            None if self.strict_asymmetric => {
                self.logs.warn(
                    "OFTP2",
                    "nordgrid_oftp2::server",
                    Some(&message_id),
                    format!("OFTP2 connection '{}' missing oftp2_remote_ssid in production — SFNA 03", conn.name),
                );
                write_frame(stream, &build_sfna("03", false, "Partnership remote SSID not configured")).await?;
                return Ok(());
            }
            None => {}
        }
        match expected_dest {
            Some(ref exp) => {
                let loopback_ok = !self.strict_asymmetric
                    && expected_orig.as_deref() == Some(sfid.dest.as_str());
                if sfid.dest != *exp && !loopback_ok {
                    self.logs.warn(
                        "OFTP2",
                        "nordgrid_oftp2::server",
                        Some(&message_id),
                        format!("OFTP2 SFID destination '{}' does not match partnership local SSID '{}' — SFNA 02", sfid.dest, exp),
                    );
                    write_frame(stream, &build_sfna("02", false, "Invalid destination SSID")).await?;
                    return Ok(());
                }
            }
            None if self.strict_asymmetric => {
                self.logs.warn(
                    "OFTP2",
                    "nordgrid_oftp2::server",
                    Some(&message_id),
                    format!("OFTP2 connection '{}' missing oftp2_local_ssid in production — SFNA 02", conn.name),
                );
                write_frame(stream, &build_sfna("02", false, "Partnership local SSID not configured")).await?;
                return Ok(());
            }
            None => {}
        }

        let is_encrypted_sec = sfid.sec_level == "01" || sfid.sec_level == "03";
        let is_signed_sec = sfid.sec_level == "02" || sfid.sec_level == "03";
        // Per RFC 5024 §5.2, SFNA rejects only the single file and leaves the session open in Speaker state.
        if conn.require_encrypted && !is_encrypted_sec {
            // RFC 5024 §5.3.5 SFNA '17' = Unencrypted file not allowed
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("OFTP2 unencrypted file '{}' (SFIDSEC='{}') rejected with SFNA 17", sfid.dsn, sfid.sec_level),
            );
            write_frame(stream, &build_sfna("17", false, "Encryption required by policy")).await?;
            return Ok(());
        }
        if conn.require_signed && !is_signed_sec {
            // RFC 5024 §5.3.5 SFNA '20' = Unsigned file not allowed
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("OFTP2 unsigned file '{}' (SFIDSEC='{}') rejected with SFNA 20", sfid.dsn, sfid.sec_level),
            );
            write_frame(stream, &build_sfna("20", false, "CMS signature required by policy")).await?;
            return Ok(());
        }
        if !matches!(sfid.comp_alg, '0' | '1') {
            // RFC 5024 §5.3.5 SFNA '18' = Unsupported compression algorithm
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("OFTP2 unsupported SFIDCOMP='{}' on '{}' rejected with SFNA 18", sfid.comp_alg, sfid.dsn),
            );
            write_frame(
                stream,
                &build_sfna("18", false, "Unsupported SFIDCOMP compression algorithm (only 0=none, 1=CMS ZLIB)"),
            )
            .await?;
            return Ok(());
        }
        // RFC 5024 §10.2 / Odette OP08 v2.4:
        // Suite '04' = AES-256-CBC + RSA_PKCS1_15 + SHA-256 (suite '01'/'02' use SHA-1 which we refuse).
        let partner_uses_crypto = is_encrypted_sec || is_signed_sec || sfid.sign_eerp == 'Y';
        if partner_uses_crypto && sfid.cipher_suite != "04" {
            // RFC 5024 §5.3.5 SFNA '15' = Invalid/unsupported cipher suite
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!(
                    "OFTP2 unsupported cipher suite SFIDCIPH='{}' on '{}' rejected with SFNA 15 (expected '04')",
                    sfid.cipher_suite, sfid.dsn
                ),
            );
            write_frame(
                stream,
                &build_sfna(
                    "15",
                    false,
                    "Unsupported cipher suite (use suite 04: AES-256-CBC + RSA + SHA-256)",
                ),
            )
            .await?;
            return Ok(());
        }
        if !partner_uses_crypto && !matches!(sfid.cipher_suite.as_str(), "00" | "04") {
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("OFTP2 unsupported cipher suite SFIDCIPH='{}' on '{}' rejected with SFNA 15", sfid.cipher_suite, sfid.dsn),
            );
            write_frame(stream, &build_sfna("15", false, "Unsupported cipher suite")).await?;
            return Ok(());
        }

        // Atomic duplicate detection before accepting DATA
        if let Some(existing_uuid) = self.db.claim_message_id(Protocol::Oftp2, &dedup_key, &env_id)? {
            // Only send permanent SFNA 13 (retry=N) when the original message row is durably committed!
            // If an identical transfer is currently in-flight, return retryable SFNA 99 (retry=Y).
            if self.db.get_message(&existing_uuid)?.is_none() {
                self.logs.warn(
                    "OFTP2",
                    "nordgrid_oftp2::server",
                    Some(&message_id),
                    format!(
                        "Concurrent in-flight OFTP2 dataset '{}' (claim={}); returning retryable SFNA 99 retry=Y",
                        sfid.dsn, existing_uuid
                    ),
                );
                write_frame(stream, &build_sfna("99", true, "Transfer in progress; please retry")).await?;
                return Ok(());
            }
            self.logs.warn(
                "OFTP2",
                "nordgrid_oftp2::server",
                Some(&message_id),
                format!("OFTP2 DUPLICATE dataset '{}' blocked (original={})", sfid.dsn, existing_uuid),
            );
            let now = Utc::now();
            let dup_rec = MessageRecord {
                id: env_id.clone(),
                protocol: Protocol::Oftp2,
                direction: Direction::Inbound,
                status: MessageStatus::Duplicate,
                connection_id: Some(conn.id.clone()),
                partner_name: conn.name.clone(),
                message_id: message_id.clone(),
                sender_id: sfid.orig.clone(),
                receiver_id: sfid.dest.clone(),
                filename: sfid.dsn.clone(),
                content_type: "application/EDIFACT".into(),
                payload_size: 0,
                payload_sha256: String::new(),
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
                receipt_type: Some("OFTP2-SFNA-DUP".into()),
                receipt_status: Some("DUPLICATE_REJECTED_SFNA_13".into()),
                vault_dir: None,
                error_message: Some(format!("Duplicate OFTP2 file blocked (original={})", existing_uuid)),
                headers: BTreeMap::new(),
                metadata: serde_json::json!({ "original_envelope_id": existing_uuid }),
                created_at: now,
                updated_at: now,
            };
            let _ = self.db.save_message(&dup_rec, "DUPLICATE_BLOCKED", format!("Duplicate OFTP2 dataset blocked (original={})", existing_uuid));
            // RFC 5024 §5.3.5 SFNA '13' = Duplicate file, retry=N
            write_frame(stream, &build_sfna("13", false, "Duplicate file already processed")).await?;
            return Ok(());
        }

        // Everything from SFPA through WORM + DB + Corner-4 commit runs inside an inner block:
        // ANY error prior to durable commit guarantees `release_message_id` is called so legitimate
        // partner retries are NEVER permanently blocked by SFNA 13!
        let commit_res: Result<(MessageRecord, Vec<u8>)> = async {
            // Send SFPA (Start File Positive Answer — RFC 5024 §5.3.4: implicit initial credit = eff_credit!)
            write_frame(stream, b"200000000000000000").await?;

            // Receive DATA frames until EFID ('T') using RFC 5024 §4.4.1 / §9.10 credit window flow control:
            // Only transmit CDT ('C  ') when the negotiated credit window reaches 0, then reset window!
            let mut wire_data = Vec::new();
            let mut recv_credit = eff_credit.max(1);
            loop {
                let frame = read_frame(stream).await?;
                if frame.is_empty() {
                    bail!("empty OFTP2 frame");
                }
                match frame[0] {
                    b'D' => {
                        if recv_credit == 0 {
                            let _ = write_frame(stream, &build_esid("05", "Credit window exceeded")).await;
                            bail!("OFTP2 speaker sent DATA with zero remaining credit");
                        }
                        if let Err(e) = decode_data_subrecords(&frame[1..], &mut wire_data, MAX_OFTP2_PAYLOAD) {
                            let _ = write_frame(stream, &build_esid("06", "DATA frame error")).await;
                            return Err(e);
                        }
                        recv_credit -= 1;
                        if recv_credit == 0 {
                            // Window exhausted: replenish full negotiated credit window with a single CDT!
                            write_frame(stream, b"C  ").await?;
                            recv_credit = eff_credit.max(1);
                        }
                    }
                    b'T' => {
                        let efid = parse_efid(&frame)?;
                        if efid.unit_count != 0 && efid.unit_count != wire_data.len() as u64 {
                            let _ = write_frame(stream, &build_efna("11", "EFID unit count mismatch")).await;
                            bail!(
                                "OFTP2 EFID unit count mismatch (header={}, received={})",
                                efid.unit_count,
                                wire_data.len()
                            );
                        }
                        break;
                    }
                    b'F' => bail!("OFTP2 session aborted early with ESID before EFID"),
                    other => bail!("unexpected OFTP2 command byte 0x{:02x}", other),
                }
            }

            let turn = large_document(wire_data.len()).await;
            // Cryptographically unwrap CMS encryption (01), CMS signature (02), both (03),
            // and optional RFC 5024 §6.5 CMS ZLIB compression (SFIDCOMP='1') BEFORE EFPA!
            let want_comp = sfid.comp_alg == '1';
            let unwrap_res: std::result::Result<
                (Vec<u8>, bool, bool, bool, Option<String>, Option<String>),
                (&'static str, anyhow::Error),
            > = (|| match sfid.sec_level.as_str() {
                "01" => {
                    let (mut plain, alg) = self
                        .decrypt_cms_with_local_keys(conn, &wire_data)
                        .map_err(|e| ("22", e))?;
                    let mut was_comp = false;
                    if want_comp {
                        plain = cms_decompress_zlib(&plain)
                            .context("OFTP2 SFIDSEC=01/SFIDCOMP=1 CMS ZLIB decompression failed")
                            .map_err(|e| ("23", e))?;
                        was_comp = true;
                    }
                    Ok((plain, true, false, was_comp, Some(alg), None))
                }
                "02" => {
                    let mut was_comp = false;
                    let verify_in = if want_comp && is_cms_compressed_data(&wire_data) {
                        was_comp = true;
                        cms_decompress_zlib(&wire_data)
                            .context("OFTP2 SFIDSEC=02/SFIDCOMP=1 outer CMS ZLIB decompression failed")
                            .map_err(|e| ("23", e))?
                    } else {
                        wire_data.clone()
                    };
                    let (mut plain, digest_alg) = self
                        .verify_embedded_cms_with_partner_certs(conn, &verify_in)
                        .map_err(|e| ("21", e))?;
                    if want_comp && !was_comp {
                        plain = cms_decompress_zlib(&plain)
                            .context("OFTP2 SFIDSEC=02/SFIDCOMP=1 inner CMS ZLIB decompression failed")
                            .map_err(|e| ("23", e))?;
                        was_comp = true;
                    }
                    Ok((plain, false, true, was_comp, None, Some(digest_alg)))
                }
                "03" => {
                    if is_cms_enveloped_data(&wire_data) {
                        let (mut inner, cipher_alg) = self
                            .decrypt_cms_with_local_keys(conn, &wire_data)
                            .map_err(|e| ("22", e))?;
                        let mut was_comp = false;
                        // RFC 5024 §6.5 supports Sign -> Compress -> Encrypt and Compress -> Sign -> Encrypt
                        if want_comp && is_cms_compressed_data(&inner) {
                            inner = cms_decompress_zlib(&inner)
                                .context("OFTP2 SFIDSEC=03/SFIDCOMP=1 CMS ZLIB decompression failed")
                                .map_err(|e| ("23", e))?;
                            was_comp = true;
                        }
                        let (mut plain, digest_alg) = self
                            .verify_embedded_cms_with_partner_certs(conn, &inner)
                            .context("OFTP2 SFIDSEC=03 inner CMS signature verification failed")
                            .map_err(|e| ("21", e))?;
                        if want_comp && !was_comp {
                            plain = cms_decompress_zlib(&plain)
                                .context("OFTP2 SFIDSEC=03/SFIDCOMP=1 inner CMS ZLIB decompression failed")
                                .map_err(|e| ("23", e))?;
                            was_comp = true;
                        }
                        Ok((plain, true, true, was_comp, Some(cipher_alg), Some(digest_alg)))
                    } else if is_cms_signed_data(&wire_data) {
                        let (mut inner, digest_alg) = self
                            .verify_embedded_cms_with_partner_certs(conn, &wire_data)
                            .context("OFTP2 SFIDSEC=03 outer CMS signature verification failed")
                            .map_err(|e| ("21", e))?;
                        let mut was_comp = false;
                        if want_comp && is_cms_compressed_data(&inner) {
                            inner = cms_decompress_zlib(&inner)
                                .context("OFTP2 SFIDSEC=03/SFIDCOMP=1 CMS ZLIB decompression failed")
                                .map_err(|e| ("23", e))?;
                            was_comp = true;
                        }
                        let (mut plain, cipher_alg) = self
                            .decrypt_cms_with_local_keys(conn, &inner)
                            .context("OFTP2 SFIDSEC=03 inner CMS decryption failed")
                            .map_err(|e| ("22", e))?;
                        if want_comp && !was_comp {
                            plain = cms_decompress_zlib(&plain)
                                .context("OFTP2 SFIDSEC=03/SFIDCOMP=1 inner CMS ZLIB decompression failed")
                                .map_err(|e| ("23", e))?;
                            was_comp = true;
                        }
                        Ok((plain, true, true, was_comp, Some(cipher_alg), Some(digest_alg)))
                    } else {
                        Err((
                            "22",
                            anyhow!("OFTP2 SFIDSEC=03 payload is neither CMS EnvelopedData nor SignedData"),
                        ))
                    }
                }
                _ => {
                    if want_comp {
                        let plain = cms_decompress_zlib(&wire_data)
                            .context("OFTP2 SFIDSEC=00/SFIDCOMP=1 CMS ZLIB decompression failed")
                            .map_err(|e| ("23", e))?;
                        Ok((plain, false, false, true, None, None))
                    } else {
                        Ok((wire_data.clone(), false, false, false, None, None))
                    }
                }
            })();

            let (payload, was_encrypted, was_signed, was_compressed, cipher_used, payload_digest_alg) =
                match unwrap_res {
                    Ok(v) => v,
                    // Says nothing about the file, so the partner must not get a refusal for it.
                    Err((_, e)) if e.is::<CertificateUnreadable>() => return Err(e),
                    Err((efna_code, e)) => {
                        let reason_text = match efna_code {
                            "21" => "CMS signature verification failed",
                            "22" => "CMS decryption failed",
                            "23" => "CMS ZLIB decompression failed",
                            _ => "CMS security verification failed",
                        };
                        drop(turn);
                        let _ = write_frame(stream, &build_efna(efna_code, reason_text)).await;
                        return Err(e);
                    }
                };

            // Build & cryptographically sign RFC 5024 §5.3.13 binary EERP:
            // - EERPDEST = Virtual File Originator (sfid.orig_raw)
            // - EERPORIG = Final Recipient (sfid.dest_raw)
            // - EERPHSH  = hash of TRANSMITTED Virtual File (wire_data), empty if unsigned!
            // - EERPSIG  = CMS embedded SignedData (econtent = EERPDSN||DATE||TIME||DEST||ORIG||HSH)
            // Honor RFC 5024 §5.3.3 SFIDSIGN strictly: only sign EERP when SFIDSIGN='Y'!
            let payload_sha_hex = sha256_hex(&payload);
            let wire_sha_hex = sha256_hex(&wire_data);
            let want_signed_eerp = sfid.sign_eerp == 'Y';
            let mut wire_hash_bytes = if want_signed_eerp {
                Sha256::digest(&wire_data).to_vec()
            } else {
                Vec::new()
            };
            if fault.oftp2_corrupt_eerp && !wire_hash_bytes.is_empty() {
                self.logs.warn("OFTP2", "nordgrid_oftp2::fault", Some(&message_id), "FAULT INJECTION: corrupting SHA-256 digest in OFTP2 EERP");
                if let Some(b0) = wire_hash_bytes.first_mut() {
                    *b0 ^= 0xFF;
                }
            }

            let eerp_dest_raw = &sfid.orig_raw; // RFC 5024 §5.3.13: EERPDEST = originator of virtual file
            let eerp_orig_raw = &sfid.dest_raw; // RFC 5024 §5.3.13: EERPORIG = final recipient of virtual file

            let eerp_sig_der: Option<Vec<u8>> = if want_signed_eerp {
                let signer_aliases: Vec<&Option<String>> = if self.strict_asymmetric {
                    vec![&conn.local_cert_alias]
                } else {
                    vec![&conn.local_cert_alias, &conn.partner_cert_alias]
                };
                let signer = signer_aliases
                    .into_iter()
                    .flatten()
                    .filter_map(|a| self.db.get_certificate_by_alias(a).transpose())
                    .find(|c| c.as_ref().map_or(true, |c| c.pem_key.is_some()))
                    .transpose()?;
                if let Some(cert) = signer {
                    let sign_input = eerp_signed_input(
                        &sfid.dsn_raw,
                        &sfid.date_raw,
                        &sfid.time_raw,
                        eerp_dest_raw,
                        eerp_orig_raw,
                        &wire_hash_bytes,
                    );
                    // RFC 5024 §5.3.13: EERPSIG MUST be CMS SignedData containing the signed data (embedded!)
                    Some(cms_sign_embedded(&sign_input, &cert.pem_cert, cert.pem_key.as_deref().unwrap())?)
                } else {
                    drop(turn);
                    let _ = write_frame(stream, &build_efna("99", "No local signing key")).await;
                    bail!("OFTP2 signed EERP required (oftp2_sign_eerp=true) but no local private key is available");
                }
            } else {
                None
            };

            let eerp_wire = build_eerp(
                &sfid.dsn_raw,
                &sfid.date_raw,
                &sfid.time_raw,
                &sfid.user_raw,
                eerp_dest_raw,
                eerp_orig_raw,
                &wire_hash_bytes,
                eerp_sig_der.as_deref(),
            );

            // Commit WORM Legal Evidence Capsule + SQLite ledger BEFORE transmitting EFPA or EERP!
            let now = Utc::now();
            let parsed = summarize(&payload, "application/EDIFACT");
            let (vault_dir, _) = self.vault.store_capsule(
                &env_id,
                "OFTP2",
                "INBOUND",
                &message_id,
                Some(&wire_data),
                &payload,
                Some(&eerp_wire),
            )?;

            let mut headers = BTreeMap::new();
            headers.insert("OFTP2-Peer".into(), peer.to_string());
            headers.insert("OFTP2-Client-SSID".into(), client_ssid.code.clone());
            headers.insert("OFTP2-SFID-DSN".into(), sfid.dsn.clone());
            headers.insert("OFTP2-SFID-ORIG".into(), sfid.orig.clone());
            headers.insert("OFTP2-SFID-DEST".into(), sfid.dest.clone());
            headers.insert("OFTP2-Security-Level".into(), sfid.sec_level.clone());
            headers.insert("OFTP2-Cipher-Suite".into(), sfid.cipher_suite.clone());
            headers.insert("OFTP2-Wire-Format".into(), "RFC5024".into());

            let contrl = if parsed.doc_format == "EDIFACT" && parsed.doc_type != "CONTRL" {
                Some(generate_edifact_contrl(&parsed))
            } else {
                None
            };

            let record = MessageRecord {
                id: env_id.clone(),
                protocol: Protocol::Oftp2,
                direction: Direction::Inbound,
                status: MessageStatus::Received,
                connection_id: Some(conn.id.clone()),
                partner_name: conn.name.clone(),
                message_id: message_id.clone(),
                sender_id: sfid.orig.clone(),
                receiver_id: sfid.dest.clone(),
                filename: sfid.dsn.clone(),
                content_type: "application/EDIFACT".into(),
                payload_size: payload.len() as i64,
                payload_sha256: payload_sha_hex,
                doc_format: parsed.doc_format.clone(),
                doc_type: parsed.doc_type.clone(),
                doc_number: parsed.doc_number.clone(),
                control_ref: parsed.control_ref.clone(),
                mic_computed: Some(format!("{}, sha-256", wire_sha_hex)),
                mic_received: Some(format!("{}, sha-256", wire_sha_hex)),
                cipher_used,
                digest_used: payload_digest_alg.or_else(|| Some("sha-256".into())),
                signed: was_signed,
                encrypted: was_encrypted,
                compressed: was_compressed,
                receipt_type: Some("OFTP2-EERP".into()),
                receipt_status: Some("EERP_PENDING_RTR".into()),
                vault_dir: Some(vault_dir),
                error_message: None,
                headers,
                metadata: serde_json::json!({
                    "summary_fields": parsed.summary_fields,
                    "line_count": parsed.line_count,
                    "auto_contrl_ready": contrl.is_some(),
                    "auto_contrl": contrl,
                    "wire_format": "RFC 5024",
                    "wire_sha256": wire_sha_hex,
                    "eerp_signed": want_signed_eerp,
                }),
                created_at: now,
                updated_at: now,
            };
            let ev_detail = format!(
                "OFTP2 dataset '{}' committed (signed={} encrypted={} compressed={})",
                sfid.dsn, was_signed, was_encrypted, was_compressed
            );
            // The partner is about to collect this receipt here. Held before the commit, because after it other
            // sessions see the receipt.
            receipts.take_new(&env_id);
            self.db.commit_inbound_atomically(
                &record,
                &[],
                &[("RECEIVED", ev_detail.as_str())],
                self.transactional_corner4,
            )?;
            Ok((record, payload))
        }
        .await;

        let (record, payload) = match commit_res {
            Ok(v) => v,
            Err(e) => {
                let _ = self.db.release_message_id(Protocol::Oftp2, &dedup_key, &env_id);
                return Err(e);
            }
        };

        // Wake production delivery worker (or run sandbox virtual webhook hook) AFTER atomic DB commit!
        if let Some(ref hook) = self.inbound_hook {
            hook(record.clone(), payload);
        }
        self.logs.info(
            "OFTP2",
            "nordgrid_oftp2::server",
            Some(&message_id),
            format!("OFTP2 RECEIVED '{}' ({} {} #{}) — document & delivery jobs committed, sending EFPA (EERP queued for CD)", record.filename, record.doc_format, record.doc_type, record.doc_number),
        );

        // Send EFPA('4Y') and return to `handle_session` loop per RFC 5024 §5.2:
        // - If partner sends another pipelined SFID('H'), we accept it cleanly in the same session!
        // - When partner sends CD('R'), `handle_session`'s `b'R'` arm flushes ALL `EERP_PENDING_RTR`
        //   receipts (including this file AND any prior dropped-session files!) that no other session holds,
        //   and marks each acknowledged ONLY after receiving RTR('P').
        receipts.asked(&record.id);
        write_frame(stream, b"4Y").await?;
        Ok(())
    }

    /// Outbound RFC 5024 OFTP2 client:
    /// SSRM -> SSID -> SFID -> SFPA -> DATA (subrecords + CDT) -> EFID -> EFPA -> CD -> Binary EERP -> RTR -> ESID.
    pub async fn send_message(
        &self,
        conn: &PartnerConnection,
        dataset_name: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<MessageRecord> {
        self.send_message_with_timestamp(conn, dataset_name, content_type, payload, None)
            .await
    }

    /// Outbound RFC 5024 OFTP2 client with optional explicit `(SFIDDATE, SFIDTIME)` for idempotent pre-EFPA retries.
    pub async fn send_message_with_timestamp(
        &self,
        conn: &PartnerConnection,
        dataset_name: &str,
        content_type: &str,
        payload: &[u8],
        override_date_time: Option<(&str, &str)>,
    ) -> Result<MessageRecord> {
        let env_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let (date_str, time_str) = match override_date_time {
            Some((d, t)) if !d.is_empty() && !t.is_empty() => (d.to_string(), t.to_string()),
            _ => (now.format("%Y%m%d").to_string(), next_oftp2_time_str(now)),
        };
        let dsn: String = dataset_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-')
            .take(26)
            .collect();
        let dsn = if dsn.is_empty() { "VDA_ORDERS.EDI".into() } else { dsn };
        let message_id = format!("oftp2-{}-{}-{}", dsn, date_str, time_str);

        // Validate required OFTP2 connection identity & credentials BEFORE applying demo defaults or creating a vault capsule!
        let (host, port) = self.address(conn)?;
        let local_ssid = match conn.oftp2_local_ssid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s,
            None if self.strict_asymmetric => bail!(
                "OFTP2 connection '{}' is missing oftp2_local_ssid (required in production mode)",
                conn.name
            ),
            None => "O0013NORDGRID001",
        };
        let remote_ssid = match conn.oftp2_remote_ssid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s,
            None if self.strict_asymmetric => bail!(
                "OFTP2 connection '{}' is missing oftp2_remote_ssid (required in production mode)",
                conn.name
            ),
            None => "O0013PARTNER001",
        };
        let password = match conn.oftp2_password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => p,
            None => bail!("OFTP2 connection '{}' has no password. Set the session password that you agreed with the partner", conn.name),
        };

        let turn = large_document(payload.len()).await;
        let parsed = summarize(payload, content_type);
        let payload_sha = sha256_hex(payload);

        self.logs.info(
            "OFTP2",
            "nordgrid_oftp2::client",
            Some(&message_id),
            format!("Starting OFTP2 send to {}:{} (DSN='{}', {} bytes)", host, port, dsn, payload.len()),
        );

        // Fail CLOSED if policy requires signing or encryption and certificate alias is missing (no silent SFIDSEC=00 downgrade!)
        if conn.require_signed && conn.local_cert_alias.as_deref().map_or(true, |s| s.trim().is_empty()) {
            bail!(
                "OFTP2 connection '{}' has require_signed=true but no local_cert_alias configured (refusing unsigned downgrade)",
                conn.name
            );
        }
        if conn.require_encrypted && conn.partner_cert_alias.as_deref().map_or(true, |s| s.trim().is_empty()) {
            bail!(
                "OFTP2 connection '{}' has require_encrypted=true but no partner_cert_alias configured (refusing plaintext downgrade)",
                conn.name
            );
        }

        // Sign (CMS embedded SignedData) and/or Encrypt (CMS EnvelopedData) per RFC 5024 §6.5
        let want_sign = conn.require_signed || conn.local_cert_alias.as_deref().map_or(false, |s| !s.trim().is_empty());
        let want_encrypt = conn.require_encrypted || conn.partner_cert_alias.as_deref().map_or(false, |s| !s.trim().is_empty());
        let (signed_bytes, was_signed) = if want_sign {
            let local_alias = conn.local_cert_alias.as_deref().unwrap();
            let local_cert = self
                .db
                .get_certificate_by_alias(local_alias)?
                .ok_or_else(|| anyhow!("OFTP2 local signing cert '{}' not found", local_alias))?;
            let local_key = local_cert
                .pem_key
                .as_deref()
                .ok_or_else(|| anyhow!("OFTP2 local cert '{}' has no private key", local_alias))?;
            (cms_sign_embedded(payload, &local_cert.pem_cert, local_key)?, true)
        } else {
            (payload.to_vec(), false)
        };
        // Odette OP08 v2.4 Cipher Suite '04' = AES-256-CBC + RSA_PKCS1_15 + SHA-256
        // (RFC 5024 §10.2 suite '02' uses SHA-1; always advertise '04' whenever encrypting, signing, or requesting signed EERP).
        let (wire_bytes, sec_level, cipher_used) = if want_encrypt {
            let alias = conn.partner_cert_alias.as_deref().unwrap();
            let cert = self
                .db
                .get_certificate_by_alias(alias)?
                .ok_or_else(|| anyhow!("OFTP2 partner encryption cert '{}' not found", alias))?;
            let (enc, alg) = cms_encrypt_rsa(&signed_bytes, &cert.pem_cert, "aes256-cbc")?;
            let sec = if was_signed { "03" } else { "01" };
            (enc, sec, Some(alg))
        } else if was_signed {
            (signed_bytes, "02", None)
        } else {
            (signed_bytes, "00", None)
        };
        let cipher_suite = if want_encrypt || was_signed || conn.oftp2_sign_eerp {
            "04"
        } else {
            "00"
        };

        let wire_sha_bytes = Sha256::digest(&wire_bytes).to_vec();
        let wire_sha_hex = hex::encode(&wire_sha_bytes);

        let (vault_dir, _) = self.vault.store_capsule(
            &env_id,
            "OFTP2",
            "OUTBOUND",
            &message_id,
            Some(&wire_bytes),
            payload,
            None,
        )?;

        let mut headers = BTreeMap::new();
        headers.insert("OFTP2-Target".into(), format!("{}:{}", host, port));
        headers.insert("OFTP2-Local-SSID".into(), local_ssid.into());
        headers.insert("OFTP2-Remote-SSID".into(), remote_ssid.into());
        headers.insert("OFTP2-DSN".into(), dsn.clone());
        headers.insert("OFTP2-Security-Level".into(), sec_level.into());
        headers.insert("OFTP2-Cipher-Suite".into(), cipher_suite.into());
        headers.insert(
            "OFTP2-Sign-EERP".into(),
            if conn.oftp2_sign_eerp { "Y" } else { "N" }.into(),
        );
        headers.insert("OFTP2-Wire-Format".into(), "RFC5024".into());

        let mut record = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::Oftp2,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: message_id.clone(),
            sender_id: local_ssid.into(),
            receiver_id: remote_ssid.into(),
            filename: dsn.clone(),
            content_type: content_type.to_string(),
            payload_size: payload.len() as i64,
            payload_sha256: payload_sha.clone(),
            doc_format: parsed.doc_format.clone(),
            doc_type: parsed.doc_type.clone(),
            doc_number: parsed.doc_number.clone(),
            control_ref: parsed.control_ref.clone(),
            mic_computed: Some(format!("{}, sha-256", wire_sha_hex)),
            mic_received: None,
            cipher_used: cipher_used.clone(),
            digest_used: Some("sha-256".into()),
            signed: sec_level == "02" || sec_level == "03",
            encrypted: sec_level == "01" || sec_level == "03",
            compressed: false,
            receipt_type: Some("OFTP2-EERP".into()),
            receipt_status: Some("HANDSHAKING".into()),
            vault_dir: Some(vault_dir.clone()),
            error_message: None,
            headers,
            metadata: serde_json::json!({
                "summary_fields": parsed.summary_fields,
                "line_count": parsed.line_count,
                "wire_format": "RFC 5024",
                "wire_sha256": wire_sha_hex,
                "sfid_date": date_str,
                "sfid_time": time_str,
            }),
            created_at: now,
            updated_at: now,
        };
        self.db.upsert_message(&record)?;
        drop(turn);

        self.execute_client_and_finalize(
            conn,
            &mut record,
            self.places.visit(&place_name(host, port, local_ssid)),
            &vault_dir,
            host,
            port,
            local_ssid,
            remote_ssid,
            password,
            &dsn,
            &date_str,
            &time_str,
            &wire_bytes,
            payload.len(),
            sec_level,
            cipher_suite,
            &wire_sha_bytes,
        )
        .await?;

        Ok(record)
    }

    /// Where the partner listens.
    fn address<'a>(&self, conn: &'a PartnerConnection) -> Result<(&'a str, u16)> {
        let host = match conn.oftp2_host.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(h) => h,
            None if self.strict_asymmetric => bail!(
                "OFTP2 connection '{}' is missing oftp2_host (required in production mode)",
                conn.name
            ),
            None => "127.0.0.1",
        };
        Ok((host, conn.oftp2_port.unwrap_or(6619)))
    }

    /// A place at the partner for a retry job.
    pub async fn place_for_job(&self, conn: &PartnerConnection, orig: &MessageRecord) -> Result<Visit> {
        let (host, port) = self.address(conn)?;
        self.places.place_for_job(&place_name(host, port, orig.sender_id.trim())).await
    }

    /// Retries an outbound OFTP2 transfer by retransmitting the EXACT original vaulted `raw_wire.bin`
    /// with the original `(SFIDDATE, SFIDTIME, SFIDSEC, SFIDCIPH)` so `wire_sha256` NEVER changes
    /// across attempts and late Async EERPs always correlate cleanly!
    /// Fails closed if original vault wire evidence or timestamps are missing (never silently reconstructs).
    pub async fn retry_outbound_from_vault(
        &self,
        conn: &PartnerConnection,
        orig: &MessageRecord,
        place: Visit,
    ) -> Result<MessageRecord> {
        let Some(ref orig_vdir) = orig.vault_dir else {
            bail!("OFTP2 exact-wire retry aborted (fail-closed): original message '{}' has no document vault directory", orig.id);
        };
        let (payload, wire_bytes, manifest) = self
            .vault
            .read_verified_wire_evidence(orig_vdir).await
            .with_context(|| format!("OFTP2 exact-wire retry aborted (fail-closed) for '{}'", orig.id))?;
        if manifest.payload_sha256 != orig.payload_sha256 {
            bail!(
                "OFTP2 exact-wire retry aborted (fail-closed): vault evidence integrity failure — payload hash mismatch on '{}'",
                orig.id
            );
        }
        if manifest.message_id != orig.message_id {
            bail!(
                "OFTP2 exact-wire retry aborted (fail-closed): vault evidence integrity failure — manifest message_id mismatch on '{}'",
                orig.id
            );
        }
        if let Some(expected_wire_sha) = orig.metadata.get("wire_sha256").and_then(|v| v.as_str()) {
            if manifest.raw_wire_sha256.as_deref() != Some(expected_wire_sha) {
                bail!(
                    "OFTP2 exact-wire retry aborted (fail-closed): vault evidence integrity failure — wire_sha256 mismatch on '{}'",
                    orig.id
                );
            }
        }
        let Some(date_str) = orig.metadata.get("sfid_date").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            bail!("OFTP2 exact-wire retry aborted (fail-closed): missing original sfid_date on '{}'", orig.id);
        };
        let Some(time_str) = orig.metadata.get("sfid_time").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) else {
            bail!("OFTP2 exact-wire retry aborted (fail-closed): missing original sfid_time on '{}'", orig.id);
        };

        let Some(sec_level) = orig
            .headers
            .get("OFTP2-Security-Level")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            bail!(
                "OFTP2 exact-wire retry aborted (fail-closed): missing original OFTP2-Security-Level header on '{}'",
                orig.id
            );
        };
        let Some(cipher_suite) = orig
            .headers
            .get("OFTP2-Cipher-Suite")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            bail!(
                "OFTP2 exact-wire retry aborted (fail-closed): missing original OFTP2-Cipher-Suite header on '{}'",
                orig.id
            );
        };

        let mut effective_conn = conn.clone();
        if let Some(sign_eerp_hdr) = orig.headers.get("OFTP2-Sign-EERP").map(|s| s.trim()) {
            if sign_eerp_hdr.eq_ignore_ascii_case("Y") {
                effective_conn.oftp2_sign_eerp = true;
            } else if sign_eerp_hdr.eq_ignore_ascii_case("N") {
                effective_conn.oftp2_sign_eerp = false;
            }
        }

        let env_id = Uuid::now_v7().to_string();
        let now = Utc::now();
        let dsn = orig.filename.clone();
        let message_id = orig.message_id.clone();
        let (host, port) = self.address(conn)?;
        // Preserve original transfer SSIDs from `orig` so virtual-file identity never changes across retries!
        let local_ssid = orig.sender_id.trim();
        let remote_ssid = orig.receiver_id.trim();
        if local_ssid.is_empty() || remote_ssid.is_empty() {
            bail!(
                "OFTP2 exact-wire retry aborted (fail-closed): missing original sender/receiver SSID on '{}'",
                orig.id
            );
        }
        let password = match conn.oftp2_password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => p,
            None => bail!("OFTP2 connection '{}' has no password. Set the session password that you agreed with the partner", conn.name),
        };

        let wire_sha_bytes = Sha256::digest(&wire_bytes).to_vec();
        let wire_sha_hex = hex::encode(&wire_sha_bytes);

        let (vault_dir, _) = self.vault.store_capsule(
            &env_id,
            "OFTP2",
            "OUTBOUND",
            &message_id,
            Some(&wire_bytes),
            &payload,
            None,
        )?;

        let mut record = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::Oftp2,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: message_id.clone(),
            sender_id: local_ssid.into(),
            receiver_id: remote_ssid.into(),
            filename: dsn.clone(),
            content_type: orig.content_type.clone(),
            payload_size: orig.payload_size,
            payload_sha256: orig.payload_sha256.clone(),
            doc_format: orig.doc_format.clone(),
            doc_type: orig.doc_type.clone(),
            doc_number: orig.doc_number.clone(),
            control_ref: orig.control_ref.clone(),
            mic_computed: Some(format!("{}, sha-256", wire_sha_hex)),
            mic_received: None,
            cipher_used: orig.cipher_used.clone(),
            digest_used: orig.digest_used.clone(),
            signed: orig.signed,
            encrypted: orig.encrypted,
            compressed: orig.compressed,
            receipt_type: Some("OFTP2-EERP".into()),
            receipt_status: Some("HANDSHAKING".into()),
            vault_dir: Some(vault_dir.clone()),
            error_message: None,
            headers: orig.headers.clone(),
            metadata: orig.metadata.clone(),
            created_at: now,
            updated_at: now,
        };
        self.db.upsert_message(&record)?;

        self.execute_client_and_finalize(
            &effective_conn,
            &mut record,
            place,
            &vault_dir,
            host,
            port,
            local_ssid,
            remote_ssid,
            password,
            &dsn,
            date_str,
            time_str,
            &wire_bytes,
            payload.len(),
            sec_level,
            cipher_suite,
            &wire_sha_bytes,
        )
        .await?;

        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_client_and_finalize(
        &self,
        conn: &PartnerConnection,
        record: &mut MessageRecord,
        mut visit: Visit,
        vault_dir: &str,
        host: &str,
        port: u16,
        local_ssid: &str,
        remote_ssid: &str,
        password: &str,
        dsn: &str,
        date_str: &str,
        time_str: &str,
        wire_bytes: &[u8],
        orig_len: usize,
        sec_level: &str,
        cipher_suite: &str,
        wire_sha_bytes: &[u8],
    ) -> Result<()> {
        let env_id = record.id.clone();
        let message_id = record.message_id.clone();
        let tx_res: Result<()> = loop {
            if let Err(e) = visit.enter(&self.db, record).await {
                break Err(e);
            }
            let limit = visit.time_left(OFTP2_IO_TIMEOUT);
            let res: Result<()> = async {
                let tcp = tokio::time::timeout(limit, nordgrid_core::net::connect(host, port))
                    .await
                    .map_err(|_| anyhow!("OFTP2 TCP connect to {}:{} timed out", host, port))?
                    .map_err(refused_if_closed)?;
                let _ = tcp.set_nodelay(true);
                if conn.oftp2_use_tls {
                    let connector = self.build_tls_connector(conn)?;
                    let server_name = ServerName::try_from(host.to_string())
                        .map_err(|e| anyhow!("invalid OFTP2 TLS server name '{}': {}", host, e))?;
                    let mut tls_stream = tokio::time::timeout(
                        limit,
                        connector.connect(server_name, tcp),
                    )
                    .await
                    .map_err(|_| anyhow!("OFTP2 TLS handshake timed out"))?
                    .map_err(refused_if_closed)?;
                    self.run_client_exchange_on_stream(
                        &mut tls_stream,
                        conn,
                        record,
                        &mut visit,
                        vault_dir,
                        local_ssid,
                        remote_ssid,
                        password,
                        dsn,
                        date_str,
                        time_str,
                        wire_bytes,
                        orig_len,
                        sec_level,
                        cipher_suite,
                        wire_sha_bytes,
                    )
                    .await
                } else {
                    let mut stream = tcp;
                    self.run_client_exchange_on_stream(
                        &mut stream,
                        conn,
                        record,
                        &mut visit,
                        vault_dir,
                        local_ssid,
                        remote_ssid,
                        password,
                        dsn,
                        date_str,
                        time_str,
                        wire_bytes,
                        orig_len,
                        sec_level,
                        cipher_suite,
                        wire_sha_bytes,
                    )
                    .await
                }
            }
            .await;
            match res.map_err(|e| e.downcast::<Refused>()) {
                Ok(()) => break Ok(()),
                Err(Ok(why)) => visit.refused(why),
                Err(Err(e)) => break Err(e),
            }
        };
        drop(visit);

        if let Err(e) = tx_res {
            // Guard against overwriting an already-DELIVERED, NERP_RECEIVED, or RETRY_SUPERSEDED row
            // (e.g. parallel out-of-band Async EERP or inline NERP persisted & acknowledged during SFNA 13 CD turn!)
            if let Ok(Some(fresh)) = self.db.get_message(&env_id) {
                if fresh.status == MessageStatus::Delivered
                    || fresh.receipt_status.as_deref() == Some("NERP_RECEIVED")
                    || fresh.receipt_type.as_deref() == Some("RETRY_SUPERSEDED")
                {
                    *record = fresh;
                    return Ok(());
                }
            }
            record.status = MessageStatus::Failed;
            record.receipt_status = Some("OFTP2_ERROR".into());
            record.error_message = Some(e.to_string());
            record.updated_at = Utc::now();
            self.db.save_message(record, "FAILED", e.to_string())?;
            self.logs.error(
                "OFTP2",
                "nordgrid_oftp2::client",
                Some(&message_id),
                format!("OFTP2 send failed: {}", e),
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_client_exchange_on_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        conn: &PartnerConnection,
        record: &mut MessageRecord,
        visit: &mut Visit,
        vault_dir: &str,
        local_ssid: &str,
        remote_ssid: &str,
        password: &str,
        dsn: &str,
        date_str: &str,
        time_str: &str,
        wire_bytes: &[u8],
        orig_len: usize,
        sec_level: &str,
        cipher_suite: &str,
        wire_sha_bytes: &[u8],
    ) -> Result<()> {
        let limit = visit.time_left(OFTP2_IO_TIMEOUT);
        let read_frame = async |s: &mut S| read_frame_within(limit, s).await;
        let write_frame = async |s: &mut S, frame: &[u8]| write_frame_within(limit, s, frame).await;

        // 1. Read SSRM (RFC 5024 §5.3.1)
        let closed = |e: anyhow::Error| e.downcast::<std::io::Error>().map_or_else(|e| e, refused_if_closed);
        let ssrm = read_frame(stream).await.map_err(closed)?;
        if no_resources(&ssrm) {
            bail!(Refused(format!("OFTP2 server refused the session: {}", format_esid_reason(&ssrm))));
        }
        if !ssrm.starts_with(b"IODETTE FTP READY") {
            bail!("invalid OFTP2 SSRM banner: {}", String::from_utf8_lossy(&ssrm));
        }

        // 2. Send Client SSID & validate Server SSID (RFC 5024 §5.3.2)
        write_frame(stream, &build_ssid(local_ssid, password, DEFAULT_OFTP2_SDEB, DEFAULT_OFTP2_CREDIT)).await.map_err(closed)?;
        // Some partners take one session at a time and close every other one here without a word
        let srv_ssid_raw = read_frame(stream).await.map_err(closed)?;
        if no_resources(&srv_ssid_raw) {
            bail!(Refused(format!("OFTP2 server refused the session: {}", format_esid_reason(&srv_ssid_raw))));
        }
        if srv_ssid_raw.first() == Some(&b'F') {
            bail!("OFTP2 server rejected SSID: {}", format_esid_reason(&srv_ssid_raw));
        }
        let srv_ssid = parse_ssid(&srv_ssid_raw)?;
        let expected_remote_ssid = ascii_trunc(remote_ssid.trim(), 25);
        if self.strict_asymmetric && expected_remote_ssid.is_empty() {
            let _ = write_frame(stream, &build_esid("03", "Missing remote SSID")).await;
            bail!(
                "OFTP2 connection '{}' has no oftp2_remote_ssid configured (required in production)",
                conn.name
            );
        }
        let loopback_ok = !self.strict_asymmetric && srv_ssid.code == ascii_trunc(local_ssid.trim(), 25);
        if !expected_remote_ssid.is_empty() && srv_ssid.code != expected_remote_ssid && !loopback_ok {
            let _ = write_frame(stream, &build_esid("03", "Unexpected remote SSID")).await;
            bail!(
                "OFTP2 remote server SSID mismatch (expected '{}', server identified as '{}')",
                expected_remote_ssid,
                srv_ssid.code
            );
        }
        visit.logged_in();
        let eff_sdeb = srv_ssid.sdeb.clamp(128, DEFAULT_OFTP2_SDEB);
        let eff_credit = srv_ssid.credit.clamp(1, DEFAULT_OFTP2_CREDIT);
        let mut avail_credit = eff_credit;

        // 3. Send SFID (RFC 5024 §5.3.3) & read SFPA ('2') or SFNA ('3')
        let sfid = build_sfid(
            dsn,
            date_str,
            time_str,
            remote_ssid,
            local_ssid,
            wire_bytes.len(),
            orig_len,
            sec_level,
            cipher_suite,
            '0',
            if sec_level == "00" { '0' } else { '1' },
            conn.oftp2_sign_eerp,
        );
        write_frame(stream, &sfid).await?;
        let sfpa = read_frame(stream).await?;
        match sfpa.first() {
            Some(&b'2') => {}
            Some(&b'3') => {
                let reason = format_sfna_reason(&sfpa);
                // On SFNA 13 (duplicate file — partner already accepted an earlier send!), give the partner
                // a CD ('R') turn BEFORE closing so any queued EERP/NERP for the already-accepted file is
                // collected & durably persisted right away!
                if sfpa.len() >= 3 && &sfpa[1..3] == b"13" {
                    let _ = self
                        .collect_cd_receipts_persisting_before_rtr(
                            stream,
                            conn,
                            None,
                            vault_dir,
                            local_ssid,
                            remote_ssid,
                            dsn,
                            date_str,
                            time_str,
                            wire_sha_bytes,
                        )
                        .await;
                } else {
                    let _ = write_frame(stream, &build_esid("00", "")).await;
                }
                bail!("OFTP2 server rejected SFID with SFNA: {}", reason);
            }
            Some(&b'F') => bail!("OFTP2 server ended session on SFID: {}", format_esid_reason(&sfpa)),
            _ => bail!("OFTP2 server rejected SFID: {}", String::from_utf8_lossy(&sfpa)),
        }

        // 4. Stream DATA frames with RFC 5024 §5.3.6 1-octet subrecord headers & §4.4.1/§9.10 CDT credit window
        let mut unsent = Vec::new();
        for data_frame in encode_data_frames(wire_bytes, eff_sdeb) {
            if avail_credit == 0 {
                write_bytes(limit, stream, &unsent).await?;
                unsent.clear();
                let ctrl = read_frame(stream).await?;
                match ctrl.first() {
                    Some(&b'C') => avail_credit = eff_credit,
                    Some(&b'5') => bail!("OFTP2 server aborted DATA with EFNA: {}", format_efna_reason(&ctrl)),
                    Some(&b'F') => bail!("OFTP2 server aborted DATA with ESID: {}", format_esid_reason(&ctrl)),
                    other => bail!("unexpected OFTP2 frame while waiting for CDT: {:?}", other),
                }
            }
            push_frame(&mut unsent, &data_frame)?;
            avail_credit -= 1;
            if unsent.len() >= OFTP2_DATA_WRITE {
                write_bytes(limit, stream, &unsent).await?;
                unsent.clear();
            }
        }

        // 5. Send EFID (RFC 5024 §5.3.8) & read EFPA ('4'), draining any trailing CDT ('C')
        let efid = format!("T{:017}{:017}", 0u64, wire_bytes.len());
        push_frame(&mut unsent, efid.as_bytes())?;
        write_bytes(limit, stream, &unsent).await?;
        loop {
            let resp = read_frame(stream).await?;
            match resp.first() {
                Some(&b'C') => continue,
                Some(&b'4') => break,
                Some(&b'5') => bail!("OFTP2 server rejected EFID with EFNA: {}", format_efna_reason(&resp)),
                Some(&b'F') => bail!("OFTP2 server aborted EFID with ESID: {}", format_esid_reason(&resp)),
                _ => bail!("OFTP2 server rejected EFID: {}", String::from_utf8_lossy(&resp)),
            }
        }

        // 6. Partner accepted the file via EFPA('4'): send CD ('R') and collect receipts, persisting
        //    EVERY EERP/NERP durably to WORM + SQLite BEFORE sending RTR ('P')!
        let current_finalized = self
            .collect_cd_receipts_persisting_before_rtr(
                stream,
                conn,
                Some(record),
                vault_dir,
                local_ssid,
                remote_ssid,
                dsn,
                date_str,
                time_str,
                wire_sha_bytes,
            )
            .await;

        if !current_finalized {
            // Partner did not return inline EERP/NERP for this file (async EERP per RFC 5024 §4.3.6):
            // conditionally mark SENT/AWAITING_ASYNC_EERP so we NEVER resend duplicate files!
            let env_id = record.id.clone();
            let transitioned = self
                .db
                .mark_outbound_sent_if_pending(&env_id, "AWAITING_ASYNC_EERP", "OFTP2 EFPA accepted; awaiting asynchronous EERP from partner")?;
            if transitioned {
                record.status = MessageStatus::Sent;
                record.receipt_status = Some("AWAITING_ASYNC_EERP".into());
                record.updated_at = Utc::now();
                self.logs.info(
                    "OFTP2",
                    "nordgrid_oftp2::client",
                    Some(&record.message_id),
                    format!("OFTP2 SENT '{}' — EFPA accepted, awaiting async EERP", dsn),
                );
            } else if let Ok(Some(fresh)) = self.db.get_message(&env_id) {
                *record = fresh;
            }
        }
        Ok(())
    }

    /// Sends `CD ('R')` and processes all EERPs/NERPs sent by the partner during its Speaker turn.
    /// Guarantees durable persistence to WORM + SQLite BEFORE transmitting `RTR ('P')` so a storage
    /// error never falsely acknowledges a receipt! Returns `true` if `current_record` was finalized.
    #[allow(clippy::too_many_arguments)]
    async fn collect_cd_receipts_persisting_before_rtr<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        conn: &PartnerConnection,
        mut current_record: Option<&mut MessageRecord>,
        vault_dir: &str,
        local_ssid: &str,
        remote_ssid: &str,
        dsn: &str,
        date_str: &str,
        time_str: &str,
        wire_sha_bytes: &[u8],
    ) -> bool {
        let mut current_finalized = false;
        if write_frame(stream, b"R").await.is_err() {
            return false;
        }
        let expected_dsn = ascii_trunc(dsn, 26);
        // As many as our own server sends in one turn. When many sessions run at once, each may first get the
        // receipts of all the others.
        for _ in 0..64 * 64 {
            let frame = match read_frame(stream).await {
                Ok(r) => r,
                Err(_) => break,
            };
            match frame.first() {
                Some(&b'E') => {
                    let matches_current = current_record.is_some()
                        && !current_finalized
                        && parse_eerp(&frame).ok().map_or(false, |e| {
                            e.dsn == expected_dsn && e.date == date_str && e.time == time_str
                        });
                    let persisted = if matches_current {
                        let rec = current_record.as_deref_mut().unwrap();
                        let res = self.apply_current_eerp(
                            conn,
                            rec,
                            vault_dir,
                            local_ssid,
                            remote_ssid,
                            dsn,
                            date_str,
                            time_str,
                            wire_sha_bytes,
                            &frame,
                        ).await;
                        if res.is_ok() {
                            current_finalized = true;
                        }
                        res
                    } else {
                        self.handle_inbound_async_eerp(conn, &frame).await
                    };
                    match persisted {
                        Ok(()) => {
                            // Send RTR ('P') ONLY AFTER durable WORM + SQLite persistence succeeded!
                            if write_frame(stream, b"P").await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            // Do NOT send RTR on storage failure so the partner retains the EERP for retry!
                            self.logs.error(
                                "OFTP2",
                                "nordgrid_oftp2::client",
                                None,
                                format!("Refusing RTR — failed persisting peer EERP: {:#}", e),
                            );
                            break;
                        }
                    }
                }
                Some(&b'N') => {
                    let expected_nerp_dest = ascii_trunc(local_ssid, 25);
                    let expected_nerp_orig = ascii_trunc(remote_ssid, 25);
                    let matches_current = current_record.is_some()
                        && !current_finalized
                        && frame.len() >= 101
                        && String::from_utf8_lossy(&frame[1..27]).trim() == expected_dsn
                        && String::from_utf8_lossy(&frame[33..41]).trim() == date_str
                        && String::from_utf8_lossy(&frame[41..51]).trim() == time_str
                        && String::from_utf8_lossy(&frame[51..76]).trim() == expected_nerp_dest
                        && String::from_utf8_lossy(&frame[76..101]).trim() == expected_nerp_orig;
                    let persisted = if matches_current {
                        let rec = current_record.as_deref_mut().unwrap();
                        let reason = format_nerp_reason(&frame);
                        let r = self.vault.update_receipt(vault_dir, &frame).await.and_then(|_| {
                            rec.status = MessageStatus::Failed;
                            rec.receipt_status = Some("NERP_RECEIVED".into());
                            rec.error_message = Some(format!(
                                "OFTP2 partner returned NERP (negative receipt): {}",
                                reason
                            ));
                            rec.updated_at = Utc::now();
                            self.db.save_message(rec, "FAILED", format!("Partner NERP: {}", reason))?;
                            Ok(())
                        });
                        if r.is_ok() {
                            current_finalized = true;
                            self.logs.error(
                                "OFTP2",
                                "nordgrid_oftp2::client",
                                Some(&rec.message_id),
                                format!("OFTP2 NERP received for '{}': {}", dsn, reason),
                            );
                        }
                        r
                    } else {
                        self.handle_inbound_async_nerp(conn, &frame).await
                    };
                    match persisted {
                        Ok(()) => {
                            if write_frame(stream, b"P").await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            self.logs.error(
                                "OFTP2",
                                "nordgrid_oftp2::client",
                                None,
                                format!("Refusing RTR — failed persisting peer NERP: {:#}", e),
                            );
                            break;
                        }
                    }
                }
                Some(&b'H') => {
                    // RFC 5024 §4.3.2: peer attempted to push a file during our outbound CD turn;
                    // decline with retryable SFNA 14 (retry=Y) and continue collecting any queued EERPs/NERPs!
                    if write_frame(stream, &build_sfna("14", true, "Use dedicated inbound session"))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Some(&b'R') => {
                    let _ = write_frame(stream, &build_esid("00", "")).await;
                    break;
                }
                Some(&b'F') => break,
                _ => break,
            }
        }
        current_finalized
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_current_eerp(
        &self,
        conn: &PartnerConnection,
        record: &mut MessageRecord,
        vault_dir: &str,
        local_ssid: &str,
        remote_ssid: &str,
        dsn: &str,
        date_str: &str,
        time_str: &str,
        wire_sha_bytes: &[u8],
        eerp_raw: &[u8],
    ) -> Result<()> {
        match parse_eerp(eerp_raw) {
            Err(e) => {
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("EERP_MALFORMED".into());
                record.error_message = Some(format!("Malformed RFC 5024 EERP: {}", e));
            }
            Ok(eerp) => {
                let verified_sig = if !eerp.signature.is_empty() {
                    let sign_input = eerp_signed_input(
                        &eerp.dsn_raw,
                        &eerp.date_raw,
                        &eerp.time_raw,
                        &eerp.dest_raw,
                        &eerp.orig_raw,
                        &eerp.file_hash,
                    );
                    self.verify_eerp_signature(conn, &sign_input, &eerp.signature)?
                } else {
                    false
                };
                let require_signed = match record.headers.get("OFTP2-Sign-EERP").map(|s| s.trim()) {
                    Some(v) if v.eq_ignore_ascii_case("Y") => true,
                    Some(v) if v.eq_ignore_ascii_case("N") => false,
                    _ => conn.oftp2_sign_eerp,
                };
                let expected_dsn = ascii_trunc(dsn, 26);
                let expected_eerp_dest = ascii_trunc(local_ssid, 25);
                let expected_eerp_orig = ascii_trunc(remote_ssid, 25);
                let hash_matches = if !require_signed
                    && eerp.signature.is_empty()
                    && eerp.file_hash.is_empty()
                {
                    true
                } else {
                    eerp.file_hash == wire_sha_bytes
                };
                let meta_matches = eerp.dsn == expected_dsn
                    && eerp.date == date_str
                    && eerp.time == time_str
                    && eerp.dest == expected_eerp_dest
                    && eerp.orig == expected_eerp_orig;
                if !hash_matches {
                    record.status = MessageStatus::Failed;
                    record.receipt_status = Some("EERP_DIGEST_MISMATCH".into());
                    record.error_message = Some("OFTP2 EERP SHA-256 digest mismatch".into());
                } else if !meta_matches {
                    record.status = MessageStatus::Failed;
                    record.receipt_status = Some("EERP_METADATA_MISMATCH".into());
                    record.error_message = Some(
                        "OFTP2 EERP DSN/DATE/TIME/DEST/ORIG correlation mismatch".into(),
                    );
                } else if require_signed && !verified_sig {
                    record.status = MessageStatus::Failed;
                    record.receipt_status = Some("EERP_SIG_INVALID".into());
                    record.error_message = Some(
                        "OFTP2 signed EERP verification failed against partner certificate".into(),
                    );
                } else {
                    self.vault.update_receipt(vault_dir, eerp_raw).await?;
                    record.status = MessageStatus::Delivered;
                    if !eerp.file_hash.is_empty() {
                        record.mic_received =
                            Some(format!("{}, sha-256", hex::encode(&eerp.file_hash)));
                    }
                    record.receipt_status = Some(
                        if verified_sig {
                            "EERP_CMS_VERIFIED"
                        } else if eerp.file_hash.is_empty() {
                            "EERP_UNSIGNED"
                        } else {
                            "EERP_HASH_VERIFIED"
                        }
                        .into(),
                    );
                    record.error_message = None;
                }
            }
        }
        record.updated_at = Utc::now();
        if record.status == MessageStatus::Delivered {
            self.db.save_message(
                record,
                "DELIVERED",
                format!(
                    "RFC 5024 OFTP2 EERP verified ({})",
                    record.receipt_status.as_deref().unwrap_or("")
                ),
            )?;
            self.logs.info(
                "OFTP2",
                "nordgrid_oftp2::client",
                Some(&record.message_id),
                format!("OFTP2 DELIVERED '{}' — EERP verified!", dsn),
            );
        } else {
            let err_txt = record
                .error_message
                .clone()
                .unwrap_or_else(|| "OFTP2 EERP verification failed".into());
            self.db.save_message(record, "EERP_FAILED", &err_txt)?;
            self.logs.error(
                "OFTP2",
                "nordgrid_oftp2::client",
                Some(&record.message_id),
                format!("OFTP2 EERP verification FAILED for '{}': {}", dsn, err_txt),
            );
        }
        Ok(())
    }

    fn find_oftp2_conn(&self, ssid: &str) -> Result<Option<PartnerConnection>> {
        if let Some(c) = self.db.find_oftp2_connection(ssid)? {
            return Ok(Some(c));
        }
        if self.strict_asymmetric {
            return Ok(None);
        }
        // Loopback demo fallback
        let all = self.db.list_connections()?;
        Ok(all.into_iter().find(|c| {
            c.enabled && c.protocol == Protocol::Oftp2 && c.oftp2_local_ssid.as_deref() == Some(ssid)
        }))
    }
}

/// Sends the frame in one write, because the header alone would be a packet (and TLS record) of its own.
async fn write_frame<S: AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) -> Result<()> {
    write_frame_within(OFTP2_IO_TIMEOUT, stream, payload).await
}

async fn write_frame_within<S: AsyncWrite + Unpin>(limit: Duration, stream: &mut S, payload: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(4 + payload.len());
    push_frame(&mut frame, payload)?;
    write_bytes(limit, stream, &frame).await
}

fn push_frame(out: &mut Vec<u8>, payload: &[u8]) -> Result<()> {
    let total = 4 + payload.len();
    if total > MAX_OFTP2_FRAME {
        bail!("outbound OFTP2 STB frame exceeds max size ({})", total);
    }
    out.extend_from_slice(&[
        STB_VERSION_FLAG,
        ((total >> 16) & 0xFF) as u8,
        ((total >> 8) & 0xFF) as u8,
        (total & 0xFF) as u8,
    ]);
    out.extend_from_slice(payload);
    Ok(())
}

async fn write_bytes<S: AsyncWrite + Unpin>(limit: Duration, stream: &mut S, bytes: &[u8]) -> Result<()> {
    tokio::time::timeout(limit, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| anyhow!("OFTP2 frame write timed out"))??;
    Ok(())
}

async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    read_frame_within(OFTP2_IO_TIMEOUT, stream).await
}

async fn read_frame_within<S: AsyncRead + Unpin>(limit: Duration, stream: &mut S) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(limit, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| anyhow!("OFTP2 frame header read timed out"))??;
    if hdr[..2] == [0x16, 0x03] {
        bail!("partner started TLS in a plaintext OFTP2 session (TLS partners must call the TLS port)");
    }
    if (hdr[0] & 0xF0) != STB_VERSION_FLAG {
        bail!("invalid OFTP2 STB version flag: 0x{:02x}", hdr[0]);
    }
    let total = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
    if total < 4 || total > MAX_OFTP2_FRAME {
        bail!("invalid OFTP2 STB frame length: {}", total);
    }
    let mut buf = vec![0u8; total - 4];
    tokio::time::timeout(limit, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("OFTP2 frame body read timed out"))??;
    Ok(buf)
}

/// Returns when the server is shutting down and the partner has been silent since `since` for `SHUTDOWN_QUIET`.
async fn quiet_at_shutdown(mut stop: watch::Receiver<bool>, since: Instant) {
    if stop.wait_for(|v| *v).await.is_err() {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(SHUTDOWN_QUIET.saturating_sub(since.elapsed())).await;
}

/// Reads a frame, or ends the session with ESID '05' (local site close down) and returns `None` when the server
/// shuts down before the partner has started sending one.
async fn read_frame_unless_shutdown<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    stop: &watch::Receiver<bool>,
) -> Result<Option<Vec<u8>>> {
    let mut first = [0u8; 1];
    tokio::select! {
        res = tokio::time::timeout(OFTP2_IO_TIMEOUT, stream.read_exact(&mut first)) => {
            res.map_err(|_| anyhow!("OFTP2 frame header read timed out"))??;
        }
        _ = quiet_at_shutdown(stop.clone(), Instant::now()) => {
            let _ = write_frame(stream, &build_esid("05", "Server is restarting")).await;
            let _ = stream.shutdown().await;
            return Ok(None);
        }
    }
    read_frame(&mut (&first[..]).chain(stream)).await.map(Some)
}

fn ascii_trunc(s: &str, max: usize) -> String {
    s.chars().filter(|c| c.is_ascii() && !c.is_control()).take(max).collect()
}

// -----------------------------------------------------------------------------
// RFC 5024 §5.3.2 SSID (61 octets)
// -----------------------------------------------------------------------------
struct ParsedSsid {
    level: char,
    code: String,
    password: String,
    sdeb: usize,
    credit: usize,
}

fn build_ssid(code: &str, password: &str, sdeb: usize, credit: usize) -> Vec<u8> {
    // RFC 5024 §5.3.2: 'X' + Level(1) + Code(25) + Pswd(8) + SDEB(5) + SR(1) + CMPR(1) + REST(1) + SPEC(1) + CRED(3) + AUTH(1) + RSV1(4) + USER(8) + '\r' = 61 bytes
    let sdeb = sdeb.clamp(128, 99999);
    let credit = credit.clamp(1, 999);
    format!(
        "X5{:<25}{:<8}{:05}BNYN{:03}N    NORDGRID\r",
        ascii_trunc(code, 25),
        ascii_trunc(password.trim(), 8),
        sdeb,
        credit,
    )
    .into_bytes()
}

fn parse_ssid(buf: &[u8]) -> Result<ParsedSsid> {
    if buf.len() < 47 || buf[0] != b'X' {
        bail!("malformed OFTP2 SSID frame (len={})", buf.len());
    }
    let sdeb = String::from_utf8_lossy(&buf[35..40])
        .trim()
        .parse::<usize>()
        .unwrap_or(DEFAULT_OFTP2_SDEB)
        .clamp(128, 99999);
    let credit = String::from_utf8_lossy(&buf[44..47])
        .trim()
        .parse::<usize>()
        .unwrap_or(DEFAULT_OFTP2_CREDIT)
        .clamp(1, 999);
    Ok(ParsedSsid {
        level: buf[1] as char,
        code: String::from_utf8_lossy(&buf[2..27]).trim().to_string(),
        password: String::from_utf8_lossy(&buf[27..35]).trim().to_string(),
        sdeb,
        credit,
    })
}

// -----------------------------------------------------------------------------
// RFC 5024 §5.3.3 SFID (165+ octets)
// -----------------------------------------------------------------------------
struct ParsedSfid {
    dsn: String,
    date: String,
    time: String,
    dest: String,
    orig: String,
    sec_level: String,
    cipher_suite: String,
    comp_alg: char,
    sign_eerp: char,
    dsn_raw: [u8; 26],
    date_raw: [u8; 8],
    time_raw: [u8; 10],
    user_raw: [u8; 8],
    dest_raw: [u8; 25],
    orig_raw: [u8; 25],
}

#[allow(clippy::too_many_arguments)]
fn build_sfid(
    dsn: &str,
    date: &str,
    time: &str,
    dest: &str,
    orig: &str,
    wire_len: usize,
    orig_len: usize,
    sec_level: &str,
    cipher_suite: &str,
    comp_alg: char,
    env_fmt: char,
    sign_eerp: bool,
) -> Vec<u8> {
    // Exact RFC 5024 §5.3.3 offsets (165 octets without optional SFIDDESC):
    // 0:H(1) 1:DSN(26) 27:RSV1(3) 30:DATE(8) 38:TIME(10) 48:USER(8) 56:DEST(25) 81:ORIG(25)
    // 106:FMT(1) 107:LRECL(5) 112:FSIZ(13) 125:OSIZ(13) 138:REST(17)
    // 155:SEC(2) 157:CIPH(2) 159:COMP(1) 160:ENV(1) 161:SIGN(1) 162:DESCL(3)
    let fsiz_kb = wire_len.div_ceil(1024);
    let osiz_kb = orig_len.div_ceil(1024);
    let sec = ascii_trunc(sec_level, 2);
    let ciph = ascii_trunc(cipher_suite, 2);
    format!(
        "H{:<26}   {:<8}{:<10}{:<8}{:<25}{:<25}U00000{:013}{:013}00000000000000000{:0>2}{:0>2}{}{}{}000",
        ascii_trunc(dsn, 26),
        ascii_trunc(date, 8),
        ascii_trunc(time, 10),
        "",
        ascii_trunc(dest, 25),
        ascii_trunc(orig, 25),
        fsiz_kb,
        osiz_kb,
        sec,
        ciph,
        comp_alg,
        env_fmt,
        if sign_eerp { 'Y' } else { 'N' },
    )
    .into_bytes()
}

fn parse_sfid(buf: &[u8]) -> Result<ParsedSfid> {
    if buf.len() < 165 || buf[0] != b'H' {
        bail!("malformed RFC 5024 OFTP2 SFID frame (len={}, expected >= 165)", buf.len());
    }
    let desc_len: usize = String::from_utf8_lossy(&buf[162..165])
        .trim()
        .parse()
        .unwrap_or(0);
    if buf.len() < 165 + desc_len {
        bail!("truncated RFC 5024 SFID description (SFIDDESCL={})", desc_len);
    }
    let mut dsn_raw = [b' '; 26];
    let mut date_raw = [b' '; 8];
    let mut time_raw = [b' '; 10];
    let mut user_raw = [b' '; 8];
    let mut dest_raw = [b' '; 25];
    let mut orig_raw = [b' '; 25];
    dsn_raw.copy_from_slice(&buf[1..27]);
    date_raw.copy_from_slice(&buf[30..38]);
    time_raw.copy_from_slice(&buf[38..48]);
    user_raw.copy_from_slice(&buf[48..56]);
    dest_raw.copy_from_slice(&buf[56..81]);
    orig_raw.copy_from_slice(&buf[81..106]);

    Ok(ParsedSfid {
        dsn: String::from_utf8_lossy(&dsn_raw).trim().to_string(),
        date: String::from_utf8_lossy(&date_raw).trim().to_string(),
        time: String::from_utf8_lossy(&time_raw).trim().to_string(),
        dest: String::from_utf8_lossy(&dest_raw).trim().to_string(),
        orig: String::from_utf8_lossy(&orig_raw).trim().to_string(),
        sec_level: String::from_utf8_lossy(&buf[155..157]).trim().to_string(),
        cipher_suite: String::from_utf8_lossy(&buf[157..159]).trim().to_string(),
        comp_alg: buf[159] as char,
        sign_eerp: buf[161] as char,
        dsn_raw,
        date_raw,
        time_raw,
        user_raw,
        dest_raw,
        orig_raw,
    })
}

// -----------------------------------------------------------------------------
// RFC 5024 §5.3.6 DATA Subrecord Framing (1-octet HDR: [EOR:1 | COMP:1 | COUNT:6])
// -----------------------------------------------------------------------------
fn encode_data_frames(data: &[u8], max_deb: usize) -> Vec<Vec<u8>> {
    let deb_limit = max_deb.max(66); // 'D'(1) + 1 hdr + 63 payload = 65 minimum
    let mut frames = Vec::new();

    if data.is_empty() {
        frames.push(vec![b'D', 0x80]); // Single empty subrecord with EOR=1
        return frames;
    }

    let mut cur = Vec::with_capacity(deb_limit.min(data.len() + data.len() / 63 + 16));
    cur.push(b'D');

    let mut offset = 0usize;
    while offset < data.len() {
        let take = (data.len() - offset).min(63);
        let is_last = offset + take == data.len();
        if cur.len() + 1 + take > deb_limit && cur.len() > 1 {
            frames.push(cur);
            cur = Vec::with_capacity(deb_limit.min(data.len() - offset + 16));
            cur.push(b'D');
        }
        let hdr = (take as u8) | if is_last { 0x80 } else { 0x00 };
        cur.push(hdr);
        cur.extend_from_slice(&data[offset..offset + take]);
        offset += take;
    }
    if cur.len() > 1 {
        frames.push(cur);
    }
    frames
}

fn decode_data_subrecords(body: &[u8], out: &mut Vec<u8>, max_payload: usize) -> Result<bool> {
    let mut i = 0usize;
    let mut saw_eor = false;
    while i < body.len() {
        let hdr = body[i];
        i += 1;
        let eor = (hdr & 0x80) != 0;
        let compressed = (hdr & 0x40) != 0;
        let count = (hdr & 0x3F) as usize;
        if eor {
            saw_eor = true;
        }
        if out.len().saturating_add(count) > max_payload {
            bail!("OFTP2 inbound payload exceeds {} byte DoS ceiling", max_payload);
        }
        if compressed {
            if i >= body.len() {
                bail!("truncated compressed OFTP2 DATA subrecord");
            }
            let rep = body[i];
            i += 1;
            out.resize(out.len() + count, rep);
        } else {
            if i + count > body.len() {
                bail!("truncated uncompressed OFTP2 DATA subrecord (need {}, have {})", count, body.len() - i);
            }
            out.extend_from_slice(&body[i..i + count]);
            i += count;
        }
    }
    Ok(saw_eor)
}

// -----------------------------------------------------------------------------
// RFC 5024 §5.3.8 EFID
// -----------------------------------------------------------------------------
struct ParsedEfid {
    unit_count: u64,
}

fn parse_efid(buf: &[u8]) -> Result<ParsedEfid> {
    if buf.len() < 35 || buf[0] != b'T' {
        bail!("malformed RFC 5024 EFID frame (len={})", buf.len());
    }
    let unit_count = String::from_utf8_lossy(&buf[18..35])
        .trim()
        .parse::<u64>()
        .unwrap_or(0);
    Ok(ParsedEfid { unit_count })
}

// -----------------------------------------------------------------------------
// RFC 5024 §5.3.13 Binary EERP
// -----------------------------------------------------------------------------
struct ParsedEerp {
    dsn: String,
    date: String,
    time: String,
    dest: String,
    orig: String,
    dsn_raw: [u8; 26],
    date_raw: [u8; 8],
    time_raw: [u8; 10],
    dest_raw: [u8; 25],
    orig_raw: [u8; 25],
    file_hash: Vec<u8>,
    signature: Vec<u8>,
}

/// RFC 5024 §5.3.13 signed concatenation:
/// EERPDSN(26) || EERPDATE(8) || EERPTIME(10) || EERPDEST(25) || EERPORIG(25) || EERPHSH(n)
fn eerp_signed_input(
    dsn_raw: &[u8; 26],
    date_raw: &[u8; 8],
    time_raw: &[u8; 10],
    dest_raw: &[u8; 25],
    orig_raw: &[u8; 25],
    file_hash: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(26 + 8 + 10 + 25 + 25 + file_hash.len());
    out.extend_from_slice(dsn_raw);
    out.extend_from_slice(date_raw);
    out.extend_from_slice(time_raw);
    out.extend_from_slice(dest_raw);
    out.extend_from_slice(orig_raw);
    out.extend_from_slice(file_hash);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_eerp(
    dsn_raw: &[u8; 26],
    date_raw: &[u8; 8],
    time_raw: &[u8; 10],
    user_raw: &[u8; 8],
    dest_raw: &[u8; 25],
    orig_raw: &[u8; 25],
    file_hash: &[u8],
    cms_sig_der: Option<&[u8]>,
) -> Vec<u8> {
    let sig = cms_sig_der.unwrap_or(&[]);
    let h_len = u16::try_from(file_hash.len()).unwrap_or(0);
    let s_len = u16::try_from(sig.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(110 + file_hash.len() + sig.len());
    out.push(b'E'); // 0: EERPCMD (1)
    out.extend_from_slice(dsn_raw); // 1..27: EERPDSN (26)
    out.extend_from_slice(b"   "); // 27..30: EERPRSV1 (3)
    out.extend_from_slice(date_raw); // 30..38: EERPDATE (8)
    out.extend_from_slice(time_raw); // 38..48: EERPTIME (10)
    out.extend_from_slice(user_raw); // 48..56: EERPUSER (8)
    out.extend_from_slice(dest_raw); // 56..81: EERPDEST (25)
    out.extend_from_slice(orig_raw); // 81..106: EERPORIG (25)
    out.extend_from_slice(&h_len.to_be_bytes()); // 106..108: EERPHSHL (2)
    out.extend_from_slice(file_hash); // 108..108+h: EERPHSH
    out.extend_from_slice(&s_len.to_be_bytes()); // EERPSIGL (2)
    out.extend_from_slice(sig); // EERPSIG
    out
}

fn parse_eerp(buf: &[u8]) -> Result<ParsedEerp> {
    if buf.len() < 110 || buf[0] != b'E' {
        bail!("RFC 5024 EERP too short or invalid command byte (len={})", buf.len());
    }
    let mut dsn_raw = [b' '; 26];
    let mut date_raw = [b' '; 8];
    let mut time_raw = [b' '; 10];
    let mut dest_raw = [b' '; 25];
    let mut orig_raw = [b' '; 25];
    dsn_raw.copy_from_slice(&buf[1..27]);
    date_raw.copy_from_slice(&buf[30..38]);
    time_raw.copy_from_slice(&buf[38..48]);
    dest_raw.copy_from_slice(&buf[56..81]);
    orig_raw.copy_from_slice(&buf[81..106]);

    let h_len = u16::from_be_bytes([buf[106], buf[107]]) as usize;
    let sig_len_off = 108usize
        .checked_add(h_len)
        .ok_or_else(|| anyhow!("EERP hash length overflow"))?;
    if sig_len_off + 2 > buf.len() {
        bail!("truncated RFC 5024 EERP hash (EERPHSHL={})", h_len);
    }
    let file_hash = buf[108..sig_len_off].to_vec();
    let s_len = u16::from_be_bytes([buf[sig_len_off], buf[sig_len_off + 1]]) as usize;
    let sig_start = sig_len_off + 2;
    let sig_end = sig_start
        .checked_add(s_len)
        .ok_or_else(|| anyhow!("EERP signature length overflow"))?;
    if sig_end > buf.len() {
        bail!("truncated RFC 5024 EERP signature (EERPSIGL={})", s_len);
    }
    let signature = buf[sig_start..sig_end].to_vec();

    Ok(ParsedEerp {
        dsn: String::from_utf8_lossy(&dsn_raw).trim().to_string(),
        date: String::from_utf8_lossy(&date_raw).trim().to_string(),
        time: String::from_utf8_lossy(&time_raw).trim().to_string(),
        dest: String::from_utf8_lossy(&dest_raw).trim().to_string(),
        orig: String::from_utf8_lossy(&orig_raw).trim().to_string(),
        dsn_raw,
        date_raw,
        time_raw,
        dest_raw,
        orig_raw,
        file_hash,
        signature,
    })
}

// -----------------------------------------------------------------------------
// RFC 5024 §5.3.5 SFNA, §5.3.10 EFNA, §5.3.14 NERP, §5.3.16 ESID
// -----------------------------------------------------------------------------
fn build_esid(reason: &str, text: &str) -> Vec<u8> {
    let clean: String = text.chars().take(200).collect();
    let bytes = clean.as_bytes();
    let mut out = format!("F{:0>2}{:03}", ascii_trunc(reason, 2), bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.push(b'\r');
    out
}

/// ESID 08: the partner has no resources for this session at the moment.
fn no_resources(buf: &[u8]) -> bool {
    buf.starts_with(b"F08")
}

/// Each of our own names at a partner has places of its own, because a partner can limit its sessions per name.
fn place_name(host: &str, port: u16, local_ssid: &str) -> String {
    format!("{host}:{port} for {local_ssid}")
}

/// For errors before the partner's greeting, when it knows nothing about the document yet.
fn refused_if_closed(e: std::io::Error) -> anyhow::Error {
    if closed_by_partner(&e) { Refused(e.to_string()).into() } else { e.into() }
}

fn format_esid_reason(buf: &[u8]) -> String {
    if buf.len() < 3 {
        return String::from_utf8_lossy(buf).to_string();
    }
    let code = String::from_utf8_lossy(&buf[1..3]);
    if buf.len() >= 6 {
        let tlen = String::from_utf8_lossy(&buf[3..6]).trim().parse::<usize>().unwrap_or(0);
        if tlen > 0 && 6 + tlen <= buf.len() {
            return format!("ESID {} ({})", code, String::from_utf8_lossy(&buf[6..6 + tlen]));
        }
    }
    format!("ESID {}", code)
}

fn build_sfna(reason: &str, retry: bool, text: &str) -> Vec<u8> {
    let clean: String = text.chars().take(200).collect();
    let bytes = clean.as_bytes();
    let mut out = format!(
        "3{:0>2}{}{:03}",
        ascii_trunc(reason, 2),
        if retry { 'Y' } else { 'N' },
        bytes.len()
    )
    .into_bytes();
    out.extend_from_slice(bytes);
    out
}

fn format_sfna_reason(buf: &[u8]) -> String {
    if buf.len() < 4 {
        return String::from_utf8_lossy(buf).to_string();
    }
    let code = String::from_utf8_lossy(&buf[1..3]);
    let retry = buf[3] as char;
    if buf.len() >= 7 {
        let tlen = String::from_utf8_lossy(&buf[4..7]).trim().parse::<usize>().unwrap_or(0);
        if tlen > 0 && 7 + tlen <= buf.len() {
            return format!("SFNA {} retry={} ({})", code, retry, String::from_utf8_lossy(&buf[7..7 + tlen]));
        }
    }
    format!("SFNA {} retry={}", code, retry)
}

fn build_efna(reason: &str, text: &str) -> Vec<u8> {
    let clean: String = text.chars().take(200).collect();
    let bytes = clean.as_bytes();
    let mut out = format!("5{:0>2}{:03}", ascii_trunc(reason, 2), bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out
}

fn format_efna_reason(buf: &[u8]) -> String {
    if buf.len() < 3 {
        return String::from_utf8_lossy(buf).to_string();
    }
    let code = String::from_utf8_lossy(&buf[1..3]);
    if buf.len() >= 6 {
        let tlen = String::from_utf8_lossy(&buf[3..6]).trim().parse::<usize>().unwrap_or(0);
        if tlen > 0 && 6 + tlen <= buf.len() {
            return format!("EFNA {} ({})", code, String::from_utf8_lossy(&buf[6..6 + tlen]));
        }
    }
    format!("EFNA {}", code)
}

fn format_nerp_reason(buf: &[u8]) -> String {
    // RFC 5024 §5.3.14 exact NERP offsets: NERPREAS at 126..128, NERPREASL at 128..131, NERPREAST at 131..
    if buf.len() >= 131 {
        let code = String::from_utf8_lossy(&buf[126..128]);
        let tlen = String::from_utf8_lossy(&buf[128..131]).trim().parse::<usize>().unwrap_or(0);
        if tlen > 0 && 131 + tlen <= buf.len() {
            return format!("NERP {} ({})", code, String::from_utf8_lossy(&buf[131..131 + tlen]));
        }
        return format!("NERP {}", code);
    }
    String::from_utf8_lossy(buf).to_string()
}

/// A partner for tests that uses a password without TLS. New partners do not by default.
#[cfg(test)]
pub(crate) fn test_partner(name: String, protocol: Protocol) -> PartnerConnection {
    PartnerConnection {
        oftp2_password: Some("NORDGRID".into()),
        oftp2_use_tls: false,
        ..PartnerConnection::new_default(name, protocol)
    }
}

#[cfg(test)]
mod burst_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// TCP_NODELAY on the gateway's end of a connection of which the test holds the other end. Both ends are
    /// open files of this process, so it is found by its addresses.
    #[cfg(unix)]
    fn gateway_nodelay(test_end: &TcpStream) -> bool {
        let ends = (test_end.peer_addr().unwrap(), test_end.local_addr().unwrap());
        (0..4096)
            .find_map(|fd| {
                let copy = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().ok()?;
                let socket = std::net::TcpStream::from(copy);
                let found = (socket.local_addr().ok()?, socket.peer_addr().ok()?) == ends;
                found.then(|| socket.nodelay().unwrap())
            })
            .expect("the gateway's socket is open")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn every_connection_sends_small_frames_at_once() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-nodelay-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Arc::new(Oftp2Engine::new(db.clone(), vault, logs));

        // A partner connects to the gateway
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(engine.clone().start_server_bound(listener));
        let mut partner = TcpStream::connect(addr).await.unwrap();
        read_frame(&mut partner).await.unwrap();
        assert!(gateway_nodelay(&partner), "accepted connection");
        server.abort();

        // The gateway connects to a partner
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = crate::test_partner("Nodelay OFTP2".into(), Protocol::Oftp2);
        conn.oftp2_host = Some("127.0.0.1".into());
        conn.oftp2_port = Some(listener.local_addr().unwrap().port());
        conn.local_cert_alias = None;
        conn.partner_cert_alias = None;
        conn.require_signed = false;
        conn.require_encrypted = false;
        db.upsert_connection(&conn).unwrap();
        let send = tokio::spawn(async move { engine.send_message(&conn, "A.EDI", "text/plain", b"A").await });
        let accept = tokio::time::timeout(Duration::from_secs(10), listener.accept());
        let (mut partner, _) = accept.await.expect("the gateway connects").unwrap();
        write_frame(&mut partner, b"IODETTE FTP READY \r").await.unwrap();
        read_frame(&mut partner).await.unwrap();
        assert!(gateway_nodelay(&partner), "opened connection");
        drop(partner);
        let _ = send.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn frame_is_one_write() {
        struct Writes(Vec<Vec<u8>>);
        impl AsyncWrite for Writes {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                self.0.push(buf.to_vec());
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }
        let mut writes = Writes(Vec::new());
        write_frame(&mut writes, b"R").await.unwrap();
        write_frame(&mut writes, &[7; 300]).await.unwrap();
        let long = [&[0x10, 0x00, 0x01, 0x30][..], &[7; 300]].concat();
        assert_eq!(writes.0, [vec![0x10, 0, 0, 5, b'R'], long]);
    }

    #[tokio::test]
    async fn small_data_frames_are_grouped_into_large_writes_and_respect_credit() {
        struct CountWrites<S> {
            inner: S,
            writes: usize,
        }
        impl<S: AsyncRead + Unpin> AsyncRead for CountWrites<S> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl<S: AsyncWrite + Unpin> AsyncWrite for CountWrites<S> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                if !buf.is_empty() {
                    self.writes += 1;
                }
                std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-batch-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Oftp2Engine::new(db.clone(), vault.clone(), logs);
        let mut conn = crate::test_partner("Batch OFTP2".into(), Protocol::Oftp2);
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013REMOTE01".into());
        conn.oftp2_password = Some("SECRET88".into());
        conn.require_signed = false;
        conn.require_encrypted = false;
        conn.oftp2_sign_eerp = false;
        db.upsert_connection(&conn).unwrap();

        let env_id = Uuid::now_v7().to_string();
        let payload: Vec<u8> = (0..60_000).map(|i| b'A' + (i % 26) as u8).collect();
        let wire_sha_bytes = Sha256::digest(&payload).to_vec();
        let (vdir, _) = vault.store_capsule(&env_id, "OFTP2", "OUTBOUND", "oftp2-BATCH.EDI-20261227-1200000001", Some(&payload), &payload, None).unwrap();
        let now = Utc::now();
        let mut record = MessageRecord {
            id: env_id,
            protocol: Protocol::Oftp2,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: "oftp2-BATCH.EDI-20261227-1200000001".into(),
            sender_id: "O0013LOCAL001".into(),
            receiver_id: "O0013REMOTE01".into(),
            filename: "BATCH.EDI".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: payload.len() as i64,
            payload_sha256: sha256_hex(&payload),
            doc_format: "RAW".into(),
            doc_type: "RAW".into(),
            doc_number: "-".into(),
            control_ref: "-".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: false,
            encrypted: false,
            compressed: false,
            receipt_type: Some("OFTP2-EERP".into()),
            receipt_status: Some("HANDSHAKING".into()),
            vault_dir: Some(vdir.clone()),
            error_message: None,
            headers: BTreeMap::new(),
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
        };
        db.upsert_message(&record).unwrap();

        let (client_raw, mut peer) = tokio::io::duplex(256 * 1024);
        let peer_task = tokio::spawn(async move {
            write_frame(&mut peer, b"IODETTE FTP READY \r").await.unwrap();
            let _ssid = read_frame(&mut peer).await.unwrap();
            // Request 256-byte DATA frames with a credit window of 99 (~25 KB > 16 KB), exercising both
            // the 16 KB write threshold and the credit-window flush before CDT.
            write_frame(&mut peer, &build_ssid("O0013REMOTE01", "SECRET88", 256, 99)).await.unwrap();
            let _sfid = read_frame(&mut peer).await.unwrap();
            write_frame(&mut peer, b"200000000000000000").await.unwrap();
            let mut got = Vec::new();
            let mut credit = 99usize;
            let mut data_frames = 0usize;
            loop {
                let frame = read_frame(&mut peer).await.unwrap();
                match frame[0] {
                    b'D' => {
                        assert!(credit > 0, "sender exceeded credit window");
                        decode_data_subrecords(&frame[1..], &mut got, MAX_OFTP2_PAYLOAD).unwrap();
                        data_frames += 1;
                        credit -= 1;
                        if credit == 0 {
                            write_frame(&mut peer, b"C  ").await.unwrap();
                            credit = 99;
                        }
                    }
                    b'T' => break,
                    other => panic!("unexpected frame 0x{other:02x}"),
                }
            }
            write_frame(&mut peer, b"4Y").await.unwrap();
            assert_eq!(read_frame(&mut peer).await.unwrap()[0], b'R');
            write_frame(&mut peer, &build_esid("00", "")).await.unwrap();
            (got, data_frames)
        });

        let mut client = CountWrites { inner: client_raw, writes: 0 };
        let mut visit = engine.places.place_for_job("batch:6619").await.unwrap();
        engine
            .run_client_exchange_on_stream(
                &mut client,
                &conn,
                &mut record,
                &mut visit,
                &vdir,
                "O0013LOCAL001",
                "O0013REMOTE01",
                "SECRET88",
                "BATCH.EDI",
                "20261227",
                "1200000001",
                &payload,
                payload.len(),
                "00",
                "00",
                &wire_sha_bytes,
            )
            .await
            .unwrap();
        let (received, data_frames) = peer_task.await.unwrap();
        assert_eq!(received, payload);
        assert!(data_frames > 200, "expected >200 256-byte DATA frames, got {data_frames}");
        // 60 KB grouped in >=16 KB writes plus credit-window flushes takes ~10 writes total, not >200.
        assert!(client.writes < 20, "expected grouped writes, saw {} writes for {data_frames} DATA frames", client.writes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rfc5024_ssid_sfid_and_eerp_exact_offsets() {
        // 1. SSID exact 61 bytes (RFC 5024 §5.3.2)
        let ssid = build_ssid("O0013BLÅBÄRSÖ_ÅÄÖ_LONG_ID_123456", "LÖSENORD99", 65536, 99);
        assert_eq!(ssid.len(), 61);
        assert_eq!(ssid[0], b'X');
        assert_eq!(ssid[1], b'5');
        assert_eq!(ssid[60], b'\r');
        let parsed_ssid = parse_ssid(&ssid).unwrap();
        assert!(parsed_ssid.code.starts_with("O0013BL"));
        assert_eq!(parsed_ssid.sdeb, 65536);
        assert_eq!(parsed_ssid.credit, 99);

        // 2. SFID exact 165 bytes & RFC 5024 §5.3.3 offsets (SFIDSEC @ 155, SFIDCIPH @ 157, SFIDCOMP @ 159, SFIDENV @ 160, SFIDSIGN @ 161, SFIDDESCL @ 162)
        let sfid = build_sfid(
            "DESADV_001.EDI",
            "20261221",
            "2130000000",
            "O0013GRANVIKAB1",
            "O0013NORDGRID001",
            2048,
            1500,
            "01",
            "04",
            '0',
            '1',
            true,
        );
        assert_eq!(sfid.len(), 165);
        assert_eq!(&sfid[155..157], b"01");
        assert_eq!(&sfid[157..159], b"04");
        assert_eq!(sfid[159], b'0');
        assert_eq!(sfid[160], b'1');
        assert_eq!(sfid[161], b'Y');
        assert_eq!(&sfid[162..165], b"000");

        let parsed_sfid = parse_sfid(&sfid).unwrap();
        assert_eq!(parsed_sfid.dsn, "DESADV_001.EDI");
        assert_eq!(parsed_sfid.dest, "O0013GRANVIKAB1");
        assert_eq!(parsed_sfid.orig, "O0013NORDGRID001");
        assert_eq!(parsed_sfid.sec_level, "01");
        assert_eq!(parsed_sfid.cipher_suite, "04");
        assert_eq!(parsed_sfid.comp_alg, '0');
        assert_eq!(parsed_sfid.sign_eerp, 'Y');

        // 3. Binary EERP exact RFC 5024 §5.3.13 offsets (EERPHSHL @ 106, EERPHSH @ 108, EERPSIGL @ 108+h)
        let fake_hash = [0xABu8; 32];
        let fake_sig = vec![0x30u8, 0x82, 0x01, 0x02];
        let eerp = build_eerp(
            &parsed_sfid.dsn_raw,
            &parsed_sfid.date_raw,
            &parsed_sfid.time_raw,
            &parsed_sfid.user_raw,
            &parsed_sfid.dest_raw,
            &parsed_sfid.orig_raw,
            &fake_hash,
            Some(&fake_sig),
        );
        assert_eq!(eerp.len(), 108 + 32 + 2 + 4);
        assert_eq!(&eerp[106..108], &32u16.to_be_bytes());
        assert_eq!(&eerp[140..142], &4u16.to_be_bytes());
        let parsed_eerp = parse_eerp(&eerp).unwrap();
        assert_eq!(parsed_eerp.dsn, "DESADV_001.EDI");
        assert_eq!(parsed_eerp.dest, "O0013GRANVIKAB1");
        assert_eq!(parsed_eerp.orig, "O0013NORDGRID001");
        assert_eq!(parsed_eerp.file_hash, fake_hash);
        assert_eq!(parsed_eerp.signature, fake_sig);

        // Verify signed concatenation length: 26 + 8 + 10 + 25 + 25 + 32 = 126 bytes
        let sign_input = eerp_signed_input(
            &parsed_eerp.dsn_raw,
            &parsed_eerp.date_raw,
            &parsed_eerp.time_raw,
            &parsed_eerp.dest_raw,
            &parsed_eerp.orig_raw,
            &parsed_eerp.file_hash,
        );
        assert_eq!(sign_input.len(), 126);

        // 4. Malformed non-UTF8 bytes never panic
        let mut malformed_ssid = vec![0xFFu8; 61];
        malformed_ssid[0] = b'X';
        malformed_ssid[1] = b'5';
        assert!(parse_ssid(&malformed_ssid).is_ok());

        let mut malformed_sfid = vec![0xFFu8; 165];
        malformed_sfid[0] = b'H';
        malformed_sfid[155] = b'0';
        malformed_sfid[156] = b'1';
        malformed_sfid[162..165].copy_from_slice(b"000");
        assert_eq!(parse_sfid(&malformed_sfid).unwrap().sec_level, "01");
    }

    #[test]
    fn rfc5024_data_subrecord_encode_and_decode_with_rle() {
        // Uncompressed multi-frame roundtrip (small SDEB = 128 bytes forces multiple DATA frames)
        let original: Vec<u8> = (0..500u32).map(|i| ((i * 37) & 0xFF) as u8).collect();
        let frames = encode_data_frames(&original, 128);
        assert!(frames.len() >= 4);
        let mut decoded = Vec::new();
        let mut eor_count = 0;
        for f in &frames {
            assert_eq!(f[0], b'D');
            assert!(f.len() <= 128);
            if decode_data_subrecords(&f[1..], &mut decoded, MAX_OFTP2_PAYLOAD).unwrap() {
                eor_count += 1;
            }
        }
        assert_eq!(eor_count, 1);
        assert_eq!(decoded, original);

        // RLE-compressed subrecord (0x40 | 5, b'A') + uncompressed EOR subrecord (0x80 | 3, b"XYZ")
        let rle_frame = [0x45u8, b'A', 0x83, b'X', b'Y', b'Z'];
        let mut rle_out = Vec::new();
        assert!(decode_data_subrecords(&rle_frame, &mut rle_out, MAX_OFTP2_PAYLOAD).unwrap());
        assert_eq!(rle_out, b"AAAAAXYZ");

        // ESID format (RFC 5024 §5.3.16)
        assert_eq!(build_esid("00", ""), b"F00000\r");
    }

    #[tokio::test]
    async fn oftp2_multi_file_session_with_sfidsec_03_signed_and_encrypted_and_dedup() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-multi-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let local_cert = nordgrid_crypto::certs::generate_x509_rsa("local", "local.test", "Local AB", 30, "x509_local").unwrap();
        let partner_cert = nordgrid_crypto::certs::generate_x509_rsa("partner", "partner.test", "Partner AB", 30, "x509_partner").unwrap();
        db.upsert_certificate(&local_cert).unwrap();
        db.upsert_certificate(&partner_cert).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut conn = crate::test_partner("Multi OFTP2".into(), Protocol::Oftp2);
        conn.oftp2_host = Some("127.0.0.1".into());
        conn.oftp2_port = Some(port);
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
        conn.oftp2_password = Some("SECRET88".into());
        conn.local_cert_alias = Some("local".into());
        conn.partner_cert_alias = Some("partner".into());
        conn.require_signed = true;
        conn.require_encrypted = true;
        db.upsert_connection(&conn).unwrap();

        let engine = Arc::new(Oftp2Engine::new(db.clone(), vault, logs));
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = engine.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv.start_server_bound_with_shutdown(listener, shut_rx).await;
        });

        // Open ONE TCP session with SMALL credit=2 and SDEB=128 to exercise multi-window RFC 5024 CDT flow control!
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let ssrm = read_frame(&mut stream).await.unwrap();
        assert!(ssrm.starts_with(b"IODETTE FTP READY"));
        write_frame(&mut stream, &build_ssid("O0013PARTNER1", "SECRET88", 128, 2)).await.unwrap();
        let srv_ssid = parse_ssid(&read_frame(&mut stream).await.unwrap()).unwrap();
        assert_eq!(srv_ssid.sdeb, 128);
        assert_eq!(srv_ssid.credit, 2);

        for (dsn, time_str, body) in [
            ("ORDER_1.EDI", "1200010000", b"UNA:+.? '\nUNB+UNOC:3+A+B+261222:1200+1'\n".as_slice()),
            ("ORDER_2.EDI", "1200020000", b"UNA:+.? '\nUNB+UNOC:3+A+B+261222:1200+2'\n".as_slice()),
        ] {
            let signed = cms_sign_embedded(body, &partner_cert.pem_cert, partner_cert.pem_key.as_deref().unwrap()).unwrap();
            let (enc, _) = cms_encrypt_rsa(&signed, &local_cert.pem_cert, "aes256-cbc").unwrap();
            let frames = encode_data_frames(&enc, 128);
            assert!(frames.len() > 4, "must span multiple credit windows of size 2");
            let sfid = build_sfid(dsn, "20261222", time_str, "O0013LOCAL001", "O0013PARTNER1", enc.len(), body.len(), "03", "04", '0', '1', true);
            write_frame(&mut stream, &sfid).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'2')); // SFPA
            let mut cred = 2usize;
            for df in &frames {
                if cred == 0 {
                    assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'C')); // CDT resets window!
                    cred = 2;
                }
                write_frame(&mut stream, df).await.unwrap();
                cred -= 1;
            }
            write_frame(&mut stream, format!("T{:017}{:017}", 0u64, enc.len()).as_bytes()).await.unwrap();
            loop {
                let r = read_frame(&mut stream).await.unwrap();
                if r.first() == Some(&b'C') { continue; }
                assert_eq!(r.first(), Some(&b'4')); // EFPA
                break;
            }
            write_frame(&mut stream, b"R").await.unwrap(); // CD
            let eerp_raw = read_frame(&mut stream).await.unwrap();
            assert_eq!(eerp_raw.first(), Some(&b'E'));
            // Verify strict RFC 5024 §5.3.13 EERP semantics:
            // EERPDEST = Virtual File Originator (O0013PARTNER1), EERPORIG = Final Recipient (O0013LOCAL001),
            // EERPHSH = SHA-256 of TRANSMITTED file (`enc`), EERPSIG = CMS embedded SignedData!
            let parsed_eerp = parse_eerp(&eerp_raw).unwrap();
            assert_eq!(parsed_eerp.dest, "O0013PARTNER1");
            assert_eq!(parsed_eerp.orig, "O0013LOCAL001");
            assert_eq!(parsed_eerp.file_hash, Sha256::digest(&enc).as_slice());
            let (embedded_bytes, _) = cms_verify_embedded(&parsed_eerp.signature, &local_cert.pem_cert).unwrap();
            let expected_sign_in = eerp_signed_input(
                &parsed_eerp.dsn_raw,
                &parsed_eerp.date_raw,
                &parsed_eerp.time_raw,
                &parsed_eerp.dest_raw,
                &parsed_eerp.orig_raw,
                &parsed_eerp.file_hash,
            );
            assert_eq!(embedded_bytes, expected_sign_in);
            write_frame(&mut stream, b"P").await.unwrap(); // RTR
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'R')); // Server hands speaker back!
        }

        // Sending exact duplicate ORDER_1.EDI in same session MUST return RFC 5024 SFNA 13 (Duplicate file)
        let dup_sfid = build_sfid("ORDER_1.EDI", "20261222", "1200010000", "O0013LOCAL001", "O0013PARTNER1", 10, 10, "03", "04", '0', '1', true);
        write_frame(&mut stream, &dup_sfid).await.unwrap();
        let sfna = read_frame(&mut stream).await.unwrap();
        assert_eq!(sfna.first(), Some(&b'3'));
        assert!(format_sfna_reason(&sfna).contains("13"));

        // Sending unsupported SHA-1 cipher suite 02 MUST return RFC 5024 SFNA 15 (Unsupported cipher suite)
        let bad_suite_sfid = build_sfid("SHA1_BAD.EDI", "20261222", "1200030000", "O0013LOCAL001", "O0013PARTNER1", 10, 10, "03", "02", '0', '1', true);
        write_frame(&mut stream, &bad_suite_sfid).await.unwrap();
        let sfna15 = read_frame(&mut stream).await.unwrap();
        assert_eq!(sfna15.first(), Some(&b'3'));
        assert!(format_sfna_reason(&sfna15).contains("15"), "expected SFNA 15 for suite 02, got {}", format_sfna_reason(&sfna15));

        // Sending SFIDCOMP='1' (Sign -> CMS ZLIB Compress -> Encrypt) MUST decompress and deliver exact plaintext!
        let comp_body = b"UNA:+.? '\nUNB+UNOC:3+COMP+TEST+261222:1205+3'\nBGM+220+ORD-COMP-99'\n";
        let comp_signed = cms_sign_embedded(comp_body, &partner_cert.pem_cert, partner_cert.pem_key.as_deref().unwrap()).unwrap();
        let comp_zlib = nordgrid_crypto::smime::cms_compress_zlib(&comp_signed).unwrap();
        let (comp_enc, _) = cms_encrypt_rsa(&comp_zlib, &local_cert.pem_cert, "aes256-cbc").unwrap();
        let comp_sfid = build_sfid("COMPRESSED_3.EDI", "20261222", "1200040000", "O0013LOCAL001", "O0013PARTNER1", comp_enc.len(), comp_body.len(), "03", "04", '1', '1', true);
        write_frame(&mut stream, &comp_sfid).await.unwrap();
        assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'2')); // SFPA
        let mut comp_cred = 2usize;
        for df in encode_data_frames(&comp_enc, 128) {
            if comp_cred == 0 {
                assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'C'));
                comp_cred = 2;
            }
            write_frame(&mut stream, &df).await.unwrap();
            comp_cred -= 1;
        }
        write_frame(&mut stream, format!("T{:017}{:017}", 0u64, comp_enc.len()).as_bytes()).await.unwrap();
        loop {
            let r = read_frame(&mut stream).await.unwrap();
            if r.first() == Some(&b'C') { continue; }
            assert_eq!(r.first(), Some(&b'4')); // EFPA
            break;
        }
        write_frame(&mut stream, b"R").await.unwrap();
        assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'E'));
        write_frame(&mut stream, b"P").await.unwrap();
        assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'R'));

        write_frame(&mut stream, &build_esid("00", "")).await.unwrap();
        let _ = shut_tx.send(true);
        let _ = srv_task.await;

        let msgs = db.list_messages(&Default::default()).unwrap();
        let received: Vec<_> = msgs.iter().filter(|m| m.status == MessageStatus::Received).collect();
        assert_eq!(received.len(), 3);
        assert!(received.iter().all(|m| m.signed && m.encrypted));
        let comp_rec = received.iter().find(|m| m.filename == "COMPRESSED_3.EDI").unwrap();
        assert!(comp_rec.compressed);
        assert_eq!(comp_rec.payload_sha256, sha256_hex(comp_body));
        assert_eq!(msgs.iter().filter(|m| m.status == MessageStatus::Duplicate).count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn oftp2_failed_cms_releases_dedup_for_retry_and_refuses_plaintext_downgrade() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-hard-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let local_cert = nordgrid_crypto::certs::generate_x509_rsa("local", "local.test", "Local AB", 30, "x509_local").unwrap();
        let partner_cert = nordgrid_crypto::certs::generate_x509_rsa("partner", "partner.test", "Partner AB", 30, "x509_partner").unwrap();
        let wrong_cert = nordgrid_crypto::certs::generate_x509_rsa("wrong", "wrong.test", "Wrong AB", 30, "x509_partner").unwrap();
        db.upsert_certificate(&local_cert).unwrap();
        db.upsert_certificate(&partner_cert).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut conn = crate::test_partner("Strict OFTP2".into(), Protocol::Oftp2);
        conn.oftp2_host = Some("127.0.0.1".into());
        conn.oftp2_port = Some(port);
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
        conn.oftp2_password = Some("SECRET88".into());
        conn.local_cert_alias = Some("local".into());
        conn.partner_cert_alias = Some("partner".into());
        conn.require_signed = true;
        conn.require_encrypted = true;
        db.upsert_connection(&conn).unwrap();

        let engine = Arc::new(Oftp2Engine::new(db.clone(), vault, logs).with_strict_asymmetric(true));
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = engine.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv.start_server_bound_with_shutdown(listener, shut_rx).await;
        });

        // 1. Outbound MUST fail closed when require_encrypted=true and partner_cert_alias=None
        let mut missing_cert_conn = conn.clone();
        missing_cert_conn.partner_cert_alias = None;
        let downgrade_err = engine.send_message(&missing_cert_conn, "NO_DOWNGRADE.EDI", "application/EDIFACT", b"DATA").await;
        assert!(downgrade_err.is_err());

        // 2. Send SFIDSEC=03 signed with WRONG cert -> server sends EFNA 14 AND releases dedup claim!
        let body = b"UNA:+.? '\nUNB+UNOC:3+A+B+261222:2115+1'\n";
        let bad_signed = cms_sign_embedded(body, &wrong_cert.pem_cert, wrong_cert.pem_key.as_deref().unwrap()).unwrap();
        let (bad_enc, _) = cms_encrypt_rsa(&bad_signed, &local_cert.pem_cert, "aes256-cbc").unwrap();
        {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &build_ssid("O0013PARTNER1", "SECRET88", DEFAULT_OFTP2_SDEB, DEFAULT_OFTP2_CREDIT)).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap();
            let sfid = build_sfid("RETRY_OK.EDI", "20261222", "2115000001", "O0013LOCAL001", "O0013PARTNER1", bad_enc.len(), body.len(), "03", "04", '0', '1', true);
            write_frame(&mut stream, &sfid).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'2')); // SFPA
            for df in encode_data_frames(&bad_enc, DEFAULT_OFTP2_SDEB) {
                write_frame(&mut stream, &df).await.unwrap();
            }
            write_frame(&mut stream, format!("T{:017}{:017}", 0u64, bad_enc.len()).as_bytes()).await.unwrap();
            let efna = read_frame(&mut stream).await.unwrap();
            assert_eq!(efna.first(), Some(&b'5')); // EFNA 21 (CMS signature verification failed)
            assert!(format_efna_reason(&efna).contains("21"));
        }

        // 3. Retry the EXACT SAME (DSN, DATE, TIME) with VALID partner cert -> MUST succeed (dedup was released!)
        let good_signed = cms_sign_embedded(body, &partner_cert.pem_cert, partner_cert.pem_key.as_deref().unwrap()).unwrap();
        let (good_enc, _) = cms_encrypt_rsa(&good_signed, &local_cert.pem_cert, "aes256-cbc").unwrap();
        // First while our key cannot be read: the session ends without a refusal, so the partner sends it again.
        {
            let key = nordgrid_core::secrets::SecretCipher::from_raw_key(&"k".repeat(40)).unwrap();
            Database::open_with_cipher(&dir.join("nordgrid.sqlite"), Some(key)).unwrap().upsert_certificate(&local_cert).unwrap();
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &build_ssid("O0013PARTNER1", "SECRET88", DEFAULT_OFTP2_SDEB, DEFAULT_OFTP2_CREDIT)).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap();
            let sfid = build_sfid("RETRY_OK.EDI", "20261222", "2115000001", "O0013LOCAL001", "O0013PARTNER1", good_enc.len(), body.len(), "03", "04", '0', '1', true);
            write_frame(&mut stream, &sfid).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'2')); // SFPA
            for df in encode_data_frames(&good_enc, DEFAULT_OFTP2_SDEB) {
                write_frame(&mut stream, &df).await.unwrap();
            }
            write_frame(&mut stream, format!("T{:017}{:017}", 0u64, good_enc.len()).as_bytes()).await.unwrap();
            let end = read_frame(&mut stream).await.ok();
            assert!(!matches!(end.as_ref().and_then(|f| f.first()), Some(b'4' | b'5')), "neither accepted nor refused: {end:?}");
            db.upsert_certificate(&local_cert).unwrap();
        }
        {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &build_ssid("O0013PARTNER1", "SECRET88", DEFAULT_OFTP2_SDEB, DEFAULT_OFTP2_CREDIT)).await.unwrap();
            let _ = read_frame(&mut stream).await.unwrap();
            let sfid = build_sfid("RETRY_OK.EDI", "20261222", "2115000001", "O0013LOCAL001", "O0013PARTNER1", good_enc.len(), body.len(), "03", "04", '0', '1', true);
            write_frame(&mut stream, &sfid).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'2')); // SFPA (NOT SFNA 13!)
            for df in encode_data_frames(&good_enc, DEFAULT_OFTP2_SDEB) {
                write_frame(&mut stream, &df).await.unwrap();
            }
            write_frame(&mut stream, format!("T{:017}{:017}", 0u64, good_enc.len()).as_bytes()).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'4')); // EFPA
            write_frame(&mut stream, b"R").await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'E')); // Signed EERP!
            write_frame(&mut stream, b"P").await.unwrap();
            let _ = read_frame(&mut stream).await;
            let _ = write_frame(&mut stream, &build_esid("00", "")).await;
        }

        let _ = shut_tx.send(true);
        let _ = srv_task.await;
        let received = db.list_messages(&Default::default()).unwrap();
        assert_eq!(received.iter().filter(|m| m.status == MessageStatus::Received).count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rfc5024_strict_peer_credit_window_embedded_eerp_and_async_nerp() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-rfc5024-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let local_cert = nordgrid_crypto::certs::generate_x509_rsa("local", "local.test", "Local AB", 30, "x509_local").unwrap();
        let partner_cert = nordgrid_crypto::certs::generate_x509_rsa("partner", "partner.test", "Partner AB", 30, "x509_partner").unwrap();
        db.upsert_certificate(&local_cert).unwrap();
        db.upsert_certificate(&partner_cert).unwrap();

        // 1. Strict RFC 5024 receiver mock (SDEB=128, Credit=2) verifying multi-window CDT + embedded EERP on transmitted bytes
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let partner_cert_pem = partner_cert.pem_cert.clone();
        let partner_key_pem = partner_cert.pem_key.clone().unwrap();
        let mock_task = tokio::spawn(async move {
            let (mut s, _) = mock_listener.accept().await.unwrap();
            write_frame(&mut s, b"IODETTE FTP READY ").await.unwrap();
            let cli_ssid = read_frame(&mut s).await.unwrap();
            assert_eq!(cli_ssid.first(), Some(&b'X'));
            // Strict RFC 5024 peer advertises small SDEB=128 and credit=2
            write_frame(&mut s, &build_ssid("O0013RFCPARTNER", "PASS", 128, 2)).await.unwrap();
            let sfid_raw = read_frame(&mut s).await.unwrap();
            let sfid = parse_sfid(&sfid_raw).unwrap();
            assert_eq!(sfid.cipher_suite, "04", "outbound MUST declare Odette OP08 v2.4 suite 04 for SHA-256!");
            write_frame(&mut s, b"200000000000000000").await.unwrap();

            let mut wire = Vec::new();
            let mut rem_credit: u16 = 2;
            let mut cdt_count = 0usize;
            loop {
                let f = read_frame(&mut s).await.unwrap();
                match f[0] {
                    b'D' => {
                        assert!(rem_credit > 0, "speaker exceeded credit window!");
                        decode_data_subrecords(&f[1..], &mut wire, MAX_OFTP2_PAYLOAD).unwrap();
                        rem_credit -= 1;
                        if rem_credit == 0 {
                            write_frame(&mut s, b"C  ").await.unwrap();
                            rem_credit = 2;
                            cdt_count += 1;
                        }
                    }
                    b'T' => break,
                    other => panic!("unexpected frame 0x{:02x}", other),
                }
            }
            assert!(cdt_count >= 2, "must exercise multiple RFC 5024 CDT credit resets, got {}", cdt_count);
            write_frame(&mut s, b"4Y").await.unwrap();
            assert_eq!(read_frame(&mut s).await.unwrap().first(), Some(&b'R'));
            // RFC 5024 §5.3.13: EERPDEST=SFIDORIG, EERPORIG=SFIDDEST, EERPHSH=SHA-256(transmitted wire), embedded CMS SignedData
            let wire_hash = Sha256::digest(&wire).to_vec();
            let sign_input = eerp_signed_input(
                &sfid.dsn_raw,
                &sfid.date_raw,
                &sfid.time_raw,
                &sfid.orig_raw,
                &sfid.dest_raw,
                &wire_hash,
            );
            let embedded_sig = cms_sign_embedded(&sign_input, &partner_cert_pem, &partner_key_pem).unwrap();
            let eerp = build_eerp(
                &sfid.dsn_raw,
                &sfid.date_raw,
                &sfid.time_raw,
                &sfid.user_raw,
                &sfid.orig_raw, // EERPDEST = Virtual File Originator
                &sfid.dest_raw, // EERPORIG = Final Recipient
                &wire_hash,
                Some(&embedded_sig),
            );
            write_frame(&mut s, &eerp).await.unwrap();
            assert_eq!(read_frame(&mut s).await.unwrap().first(), Some(&b'P'));
            write_frame(&mut s, b"R").await.unwrap();
            let _ = read_frame(&mut s).await;
        });

        let mut conn = crate::test_partner("RFC5024 Peer".into(), Protocol::Oftp2);
        conn.oftp2_host = Some("127.0.0.1".into());
        conn.oftp2_port = Some(mock_port);
        conn.oftp2_local_ssid = Some("O0013NORDGRID01".into());
        conn.oftp2_remote_ssid = Some("O0013RFCPARTNER".into());
        conn.oftp2_password = Some("PASS".into());
        conn.local_cert_alias = Some("local".into());
        conn.partner_cert_alias = Some("partner".into());
        conn.require_signed = true;
        conn.require_encrypted = true;
        conn.oftp2_sign_eerp = true;
        db.upsert_connection(&conn).unwrap();

        let engine = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()).with_strict_asymmetric(true));
        let large_payload = vec![b'A'; 600]; // Encrypted CMS exceeds 128*4 bytes -> triggers multiple CDT cycles
        let sent = engine
            .send_message(&conn, "MULTI_CDT.EDI", "application/EDIFACT", &large_payload)
            .await
            .unwrap();
        mock_task.await.unwrap();
        assert_eq!(sent.status, MessageStatus::Delivered, "strict RFC 5024 EERP must verify as Delivered: {:?}", sent.error_message);
        assert_eq!(sent.receipt_status.as_deref(), Some("EERP_CMS_VERIFIED"));

        // 2. Verify exact RFC 5024 §5.3.14 NERP offsets update an awaiting outbound message to FAILED / NERP_RECEIVED
        let awaiting_id = Uuid::now_v7().to_string();
        let awaiting_msg_id = "oftp2-ASYNC_NERP.EDI-20261222-2130000001";
        let awaiting = MessageRecord {
            id: awaiting_id.clone(),
            protocol: Protocol::Oftp2,
            direction: Direction::Outbound,
            status: MessageStatus::Sent,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: awaiting_msg_id.into(),
            sender_id: "O0013NORDGRID01".into(),
            receiver_id: "O0013RFCPARTNER".into(),
            filename: "ASYNC_NERP.EDI".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: 10,
            payload_sha256: "00".repeat(32),
            doc_format: "EDIFACT".into(),
            doc_type: "ORDERS".into(),
            doc_number: "1".into(),
            control_ref: "1".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: true,
            encrypted: true,
            compressed: false,
            receipt_type: Some("OFTP2-EERP".into()),
            receipt_status: Some("AWAITING_ASYNC_EERP".into()),
            vault_dir: None,
            error_message: None,
            headers: BTreeMap::new(),
            metadata: serde_json::json!({}),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        db.upsert_message(&awaiting).unwrap();

        // Construct exact RFC 5024 §5.3.14 NERP frame
        let pad = |s: &str, w: usize| format!("{:<width$}", s, width = w).into_bytes();
        let mut nerp = Vec::new();
        nerp.push(b'N'); // 0: CMD
        nerp.extend_from_slice(&pad("ASYNC_NERP.EDI", 26)); // 1..27: DSN
        nerp.extend_from_slice(b"      "); // 27..33: RSV1(6)
        nerp.extend_from_slice(b"20261222"); // 33..41: DATE(8)
        nerp.extend_from_slice(b"2130000001"); // 41..51: TIME(10)
        nerp.extend_from_slice(&pad("O0013NORDGRID01", 25)); // 51..76: DEST = originator
        nerp.extend_from_slice(&pad("O0013RFCPARTNER", 25)); // 76..101: ORIG = recipient
        nerp.extend_from_slice(&pad("O0013RFCPARTNER", 25)); // 101..126: CREA
        nerp.extend_from_slice(b"14"); // 126..128: REAS
        let rtxt = b"CMS signature verification failed";
        nerp.extend_from_slice(format!("{:03}", rtxt.len()).as_bytes()); // 128..131: REASL
        nerp.extend_from_slice(rtxt); // 131..: REAST

        engine.handle_inbound_async_nerp(&conn, &nerp).await.unwrap();
        let updated = db.get_message(&awaiting_id).unwrap().unwrap();
        assert_eq!(updated.status, MessageStatus::Failed);
        assert_eq!(updated.receipt_status.as_deref(), Some("NERP_RECEIVED"));
        assert!(
            updated
                .error_message
                .as_deref()
                .unwrap_or("")
                .contains("NERP 14 (CMS signature verification failed)")
        );

        // 3. Verify RFC 5024 §4.3.6 queued receipt for File 1 arriving during File 2's CD turn:
        //    - File 1 transitions SENT/AWAITING_ASYNC_EERP -> DELIVERED
        //    - File 2 cleanly transitions to SENT/AWAITING_ASYNC_EERP (NOT Failed / EERP_METADATA_MISMATCH!)
        let q_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let q_port = q_listener.local_addr().unwrap().port();
        let mut q_conn = conn.clone();
        q_conn.oftp2_port = Some(q_port);
        db.upsert_connection(&q_conn).unwrap();

        let p_cert_pem = partner_cert.pem_cert.clone();
        let p_key_pem = partner_cert.pem_key.clone().unwrap();
        let q_peer = tokio::spawn(async move {
            // Session 1: accept File 1 with EFPA('4Y'), return CD without EERP (async EERP!)
            let (mut s1, _) = q_listener.accept().await.unwrap();
            write_frame(&mut s1, b"IODETTE FTP READY ").await.unwrap();
            let _ = read_frame(&mut s1).await.unwrap();
            write_frame(&mut s1, &build_ssid("O0013RFCPARTNER", "PASS", 65536, 99)).await.unwrap();
            let sfid1 = parse_sfid(&read_frame(&mut s1).await.unwrap()).unwrap();
            assert_eq!(sfid1.cipher_suite, "04");
            write_frame(&mut s1, b"200000000000000000").await.unwrap();
            let mut wire1 = Vec::new();
            loop {
                let f = read_frame(&mut s1).await.unwrap();
                match f[0] {
                    b'D' => { decode_data_subrecords(&f[1..], &mut wire1, MAX_OFTP2_PAYLOAD).unwrap(); }
                    b'T' => break,
                    other => panic!("unexpected frame 0x{:02x}", other),
                }
            }
            write_frame(&mut s1, b"4Y").await.unwrap();
            assert_eq!(read_frame(&mut s1).await.unwrap().first(), Some(&b'R'));
            write_frame(&mut s1, b"R").await.unwrap(); // Defer File 1's EERP to next session!
            let _ = read_frame(&mut s1).await;

            // Session 2: accept File 2, then during CD turn deliver File 1's queued EERP ONLY, then CD!
            let (mut s2, _) = q_listener.accept().await.unwrap();
            write_frame(&mut s2, b"IODETTE FTP READY ").await.unwrap();
            let _ = read_frame(&mut s2).await.unwrap();
            write_frame(&mut s2, &build_ssid("O0013RFCPARTNER", "PASS", 65536, 99)).await.unwrap();
            let _sfid2 = parse_sfid(&read_frame(&mut s2).await.unwrap()).unwrap();
            write_frame(&mut s2, b"200000000000000000").await.unwrap();
            let mut wire2 = Vec::new();
            loop {
                let f = read_frame(&mut s2).await.unwrap();
                match f[0] {
                    b'D' => { decode_data_subrecords(&f[1..], &mut wire2, MAX_OFTP2_PAYLOAD).unwrap(); }
                    b'T' => break,
                    other => panic!("unexpected frame 0x{:02x}", other),
                }
            }
            write_frame(&mut s2, b"4Y").await.unwrap();
            assert_eq!(read_frame(&mut s2).await.unwrap().first(), Some(&b'R'));

            // Send File 1's queued EERP during File 2's session!
            let hash1 = Sha256::digest(&wire1).to_vec();
            let sig_in1 = eerp_signed_input(
                &sfid1.dsn_raw,
                &sfid1.date_raw,
                &sfid1.time_raw,
                &sfid1.orig_raw,
                &sfid1.dest_raw,
                &hash1,
            );
            let sig1 = cms_sign_embedded(&sig_in1, &p_cert_pem, &p_key_pem).unwrap();
            let eerp1 = build_eerp(
                &sfid1.dsn_raw,
                &sfid1.date_raw,
                &sfid1.time_raw,
                &sfid1.user_raw,
                &sfid1.orig_raw,
                &sfid1.dest_raw,
                &hash1,
                Some(&sig1),
            );
            write_frame(&mut s2, &eerp1).await.unwrap();
            assert_eq!(read_frame(&mut s2).await.unwrap().first(), Some(&b'P')); // RTR
            write_frame(&mut s2, b"R").await.unwrap(); // Hand turn back without File 2's EERP yet
            let _ = read_frame(&mut s2).await;
        });

        let f1 = engine.send_message(&q_conn, "QUEUED_1.EDI", "application/EDIFACT", b"FILE_ONE").await.unwrap();
        assert_eq!(f1.status, MessageStatus::Sent);
        assert_eq!(f1.receipt_status.as_deref(), Some("AWAITING_ASYNC_EERP"));

        let f2 = engine.send_message(&q_conn, "QUEUED_2.EDI", "application/EDIFACT", b"FILE_TWO").await.unwrap();
        q_peer.await.unwrap();
        assert_eq!(f2.status, MessageStatus::Sent, "File 2 must stay SENT/AWAITING_ASYNC_EERP, NOT fail on File 1's EERP!");
        assert_eq!(f2.receipt_status.as_deref(), Some("AWAITING_ASYNC_EERP"));

        let f1_after = db.get_message(&f1.id).unwrap().unwrap();
        assert_eq!(f1_after.status, MessageStatus::Delivered, "File 1's queued EERP must have promoted File 1 to DELIVERED!");
        assert_eq!(f1_after.receipt_status.as_deref(), Some("EERP_ASYNC_CMS_VERIFIED"));

        // 4. Regression test (High #1 across all 3 reviewers):
        //    Lost EFPA -> wire-preserving retry gets SFNA 13 -> subsequent Async EERP promotes to DELIVERED!
        let r_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r_port = r_listener.local_addr().unwrap().port();
        let mut r_conn = conn.clone();
        r_conn.oftp2_port = Some(r_port);
        db.upsert_connection(&r_conn).unwrap();

        let p_cert_pem2 = partner_cert.pem_cert.clone();
        let p_key_pem2 = partner_cert.pem_key.clone().unwrap();
        let (eerp_tx, eerp_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
        let r_peer = tokio::spawn(async move {
            // Session 1: accept DATA + EFID, store file, then DROP connection BEFORE sending EFPA!
            let (mut s1, _) = r_listener.accept().await.unwrap();
            write_frame(&mut s1, b"IODETTE FTP READY ").await.unwrap();
            let _ = read_frame(&mut s1).await.unwrap();
            write_frame(&mut s1, &build_ssid("O0013RFCPARTNER", "PASS", 65536, 99)).await.unwrap();
            let sfid1 = parse_sfid(&read_frame(&mut s1).await.unwrap()).unwrap();
            write_frame(&mut s1, b"200000000000000000").await.unwrap();
            let mut wire1 = Vec::new();
            loop {
                let f = read_frame(&mut s1).await.unwrap();
                match f[0] {
                    b'D' => { decode_data_subrecords(&f[1..], &mut wire1, MAX_OFTP2_PAYLOAD).unwrap(); }
                    b'T' => break,
                    other => panic!("unexpected frame 0x{:02x}", other),
                }
            }
            drop(s1); // Simulated TCP drop before EFPA!

            // Session 2: wire-preserving retry arrives with exact same (DSN, DATE, TIME) -> partner replies SFNA 13!
            let (mut s2, _) = r_listener.accept().await.unwrap();
            write_frame(&mut s2, b"IODETTE FTP READY ").await.unwrap();
            let _ = read_frame(&mut s2).await.unwrap();
            write_frame(&mut s2, &build_ssid("O0013RFCPARTNER", "PASS", 65536, 99)).await.unwrap();
            let sfid2 = parse_sfid(&read_frame(&mut s2).await.unwrap()).unwrap();
            assert_eq!(sfid2.dsn, sfid1.dsn);
            assert_eq!(sfid2.date, sfid1.date);
            assert_eq!(sfid2.time, sfid1.time);
            write_frame(&mut s2, &build_sfna("13", false, "Duplicate file already accepted")).await.unwrap();
            drop(s2);

            // Build signed EERP over wire1 for async delivery!
            let hash1 = Sha256::digest(&wire1).to_vec();
            let sig_in = eerp_signed_input(
                &sfid1.dsn_raw,
                &sfid1.date_raw,
                &sfid1.time_raw,
                &sfid1.orig_raw,
                &sfid1.dest_raw,
                &hash1,
            );
            let sig = cms_sign_embedded(&sig_in, &p_cert_pem2, &p_key_pem2).unwrap();
            let eerp = build_eerp(
                &sfid1.dsn_raw,
                &sfid1.date_raw,
                &sfid1.time_raw,
                &sfid1.user_raw,
                &sfid1.orig_raw,
                &sfid1.dest_raw,
                &hash1,
                Some(&sig),
            );
            let _ = eerp_tx.send(eerp);
        });

        let lost1 = engine.send_message(&r_conn, "LOST_EFPA.EDI", "application/EDIFACT", b"CRITICAL_ORDER_1").await.unwrap();
        assert_eq!(lost1.status, MessageStatus::Failed);
        assert_eq!(lost1.receipt_status.as_deref(), Some("OFTP2_ERROR"));

        // Wire-preserving retry hits SFNA 13 (creating newer retry row with same wire_sha256!)
        let retry2 = engine.retry_outbound_from_vault(&r_conn, &lost1, engine.place_for_job(&r_conn, &lost1).await.unwrap()).await.unwrap();
        assert_eq!(retry2.status, MessageStatus::Failed);
        assert!(retry2.error_message.as_deref().unwrap_or("").contains("SFNA 13"));
        assert_eq!(
            retry2.metadata.get("wire_sha256"),
            lost1.metadata.get("wire_sha256"),
            "wire-preserving retry MUST preserve exact wire_sha256!"
        );
        r_peer.await.unwrap();
        let delayed_eerp = eerp_rx.await.unwrap();

        // Simulate worker SFNA 13 transition AND subsequent ASYNC_EERP_TIMEOUT (Opus/Astra R5 High #1!):
        // Even AFTER `orig` times out to `FAILED / ASYNC_EERP_TIMEOUT` while the newer superseded retry row
        // `DUPLICATE_RETRY_SFNA_13` has the exact same `wire_sha256`, the delayed Async EERP MUST skip the
        // superseded retry row and promote `orig` to `DELIVERED`!
        let mut orig_timed_out = lost1.clone();
        orig_timed_out.status = MessageStatus::Failed;
        orig_timed_out.receipt_status = Some("ASYNC_EERP_TIMEOUT".into());
        orig_timed_out.error_message = Some("No signed Async EERP received within 1800s".into());
        db.upsert_message(&orig_timed_out).unwrap();
        db.mark_message_superseded(&retry2.id, &lost1.id, "DUPLICATE_RETRY_SFNA_13").unwrap();

        // Now partner delivers signed Async EERP AFTER timeout -> MUST skip superseded retry2 and promote lost1 to DELIVERED!
        engine.handle_inbound_async_eerp(&r_conn, &delayed_eerp).await.unwrap();
        let lost1_final = db.get_message(&lost1.id).unwrap().unwrap();
        assert_eq!(lost1_final.status, MessageStatus::Delivered, "Delayed Async EERP after SFNA 13 + ASYNC_EERP_TIMEOUT MUST promote original row to DELIVERED!");
        assert_eq!(lost1_final.receipt_status.as_deref(), Some("EERP_ASYNC_CMS_VERIFIED"));
        assert!(lost1_final.error_message.is_none());

        // 5. Verify RFC 5024 §5.2 pipelined multi-file inbound batch (SFID #1 -> EFPA -> SFID #2 -> EFPA -> CD -> EERP #1 + EERP #2)
        let batch_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let batch_port = batch_listener.local_addr().unwrap().port();
        let mut batch_conn = conn.clone();
        batch_conn.oftp2_port = Some(batch_port);
        batch_conn.oftp2_local_ssid = Some("O0013NORDGRID01".into());
        batch_conn.oftp2_remote_ssid = Some("O0013RFCPARTNER".into());
        db.upsert_connection(&batch_conn).unwrap();
        let (b_shut_tx, b_shut_rx) = watch::channel(false);
        let b_srv = engine.clone();
        let b_srv_task = tokio::spawn(async move {
            let _ = b_srv.start_server_bound_with_shutdown(batch_listener, b_shut_rx).await;
        });

        {
            let mut s = TcpStream::connect(("127.0.0.1", batch_port)).await.unwrap();
            assert!(read_frame(&mut s).await.unwrap().starts_with(b"IODETTE FTP READY"));
            write_frame(&mut s, &build_ssid("O0013RFCPARTNER", "PASS", 65536, 99)).await.unwrap();
            let _ = read_frame(&mut s).await.unwrap();

            for (dsn_b, time_b, payload_b) in [
                ("BATCH_1.EDI", "2200010001", b"BATCH_ONE".as_slice()),
                ("BATCH_2.EDI", "2200020002", b"BATCH_TWO".as_slice()),
            ] {
                let sig = cms_sign_embedded(payload_b, &partner_cert.pem_cert, partner_cert.pem_key.as_deref().unwrap()).unwrap();
                let (enc, _) = cms_encrypt_rsa(&sig, &local_cert.pem_cert, "aes256-cbc").unwrap();
                let sfid = build_sfid(dsn_b, "20261222", time_b, "O0013NORDGRID01", "O0013RFCPARTNER", enc.len(), payload_b.len(), "03", "04", '0', '1', true);
                write_frame(&mut s, &sfid).await.unwrap();
                assert_eq!(read_frame(&mut s).await.unwrap().first(), Some(&b'2')); // SFPA
                for df in encode_data_frames(&enc, 65536) {
                    write_frame(&mut s, &df).await.unwrap();
                }
                write_frame(&mut s, format!("T{:017}{:017}", 0u64, enc.len()).as_bytes()).await.unwrap();
                assert_eq!(read_frame(&mut s).await.unwrap().first(), Some(&b'4')); // EFPA (NO forced CD yet!)
            }

            // Now send ONE CD ('R') and receive BOTH queued signed EERPs back-to-back!
            write_frame(&mut s, b"R").await.unwrap();
            let e1 = read_frame(&mut s).await.unwrap();
            assert_eq!(e1.first(), Some(&b'E'));
            assert_eq!(parse_eerp(&e1).unwrap().dsn, "BATCH_1.EDI");
            write_frame(&mut s, b"P").await.unwrap(); // RTR #1

            let e2 = read_frame(&mut s).await.unwrap();
            assert_eq!(e2.first(), Some(&b'E'));
            assert_eq!(parse_eerp(&e2).unwrap().dsn, "BATCH_2.EDI");
            write_frame(&mut s, b"P").await.unwrap(); // RTR #2

            assert_eq!(read_frame(&mut s).await.unwrap().first(), Some(&b'R')); // Server returns speaker role!
            write_frame(&mut s, &build_esid("00", "")).await.unwrap();
        }
        let _ = b_shut_tx.send(true);
        let _ = b_srv_task.await;
        assert!(db.list_pending_oftp2_eerps(&batch_conn.id, &[]).unwrap().is_empty());

        // 6. Verify SFNA 13 + inline NERP in the SAME CD turn preserves NERP_RECEIVED (never overwritten by OFTP2_ERROR!)
        let nerp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let nerp_port = nerp_listener.local_addr().unwrap().port();
        let mut nerp_conn = conn.clone();
        nerp_conn.oftp2_port = Some(nerp_port);
        nerp_conn.oftp2_local_ssid = Some("O0013NORDGRID01".into());
        nerp_conn.oftp2_remote_ssid = Some("O0013RFCPARTNER".into());
        db.upsert_connection(&nerp_conn).unwrap();

        let nerp_peer_task = tokio::spawn(async move {
            // Conn 1: accept EFID, then drop TCP before EFPA (simulating lost EFPA)
            {
                let (mut s, _) = nerp_listener.accept().await.unwrap();
                write_frame(&mut s, b"IODETTE FTP READY \r").await.unwrap();
                let _ = read_frame(&mut s).await.unwrap();
                write_frame(&mut s, &build_ssid("O0013RFCPARTNER", "PASS", 4096, 99)).await.unwrap();
                let sfid_f = read_frame(&mut s).await.unwrap();
                let sfid = parse_sfid(&sfid_f).unwrap();
                write_frame(&mut s, format!("2{:017}", 0u64).as_bytes()).await.unwrap();
                loop {
                    let f = read_frame(&mut s).await.unwrap();
                    if f.first() == Some(&b'T') {
                        break; // drop before EFPA
                    }
                }
                drop(s);

                // Conn 2: retry gets SFNA 13 -> client sends CD ('R') -> peer sends NERP for that file and expects RTR ('P')!
                let (mut s2, _) = nerp_listener.accept().await.unwrap();
                write_frame(&mut s2, b"IODETTE FTP READY \r").await.unwrap();
                let _ = read_frame(&mut s2).await.unwrap();
                write_frame(&mut s2, &build_ssid("O0013RFCPARTNER", "PASS", 4096, 99)).await.unwrap();
                let _ = read_frame(&mut s2).await.unwrap(); // SFID retry
                write_frame(&mut s2, &build_sfna("13", false, "Duplicate file")).await.unwrap();
                let cd = read_frame(&mut s2).await.unwrap();
                assert_eq!(cd.first(), Some(&b'R'), "client must send CD after SFNA 13");
                let mut nerp = Vec::with_capacity(131);
                nerp.push(b'N');
                nerp.extend_from_slice(format!("{:<26}", ascii_trunc(&sfid.dsn, 26)).as_bytes());
                nerp.extend_from_slice(b"      "); // 6-byte NERPRSV1
                nerp.extend_from_slice(format!("{:<8}", ascii_trunc(&sfid.date, 8)).as_bytes());
                nerp.extend_from_slice(format!("{:<10}", ascii_trunc(&sfid.time, 10)).as_bytes());
                nerp.extend_from_slice(format!("{:<25}", ascii_trunc(&sfid.orig, 25)).as_bytes()); // NERPDEST = originator
                nerp.extend_from_slice(format!("{:<25}", ascii_trunc(&sfid.dest, 25)).as_bytes()); // NERPORIG = recipient
                nerp.extend_from_slice(format!("{:<25}", ascii_trunc(&sfid.dest, 25)).as_bytes()); // NERPCREA
                nerp.extend_from_slice(b"14"); // NERPREAS
                nerp.extend_from_slice(b"000"); // NERPREASL
                write_frame(&mut s2, &nerp).await.unwrap();
                let rtr = read_frame(&mut s2).await.unwrap();
                assert_eq!(rtr.first(), Some(&b'P'), "client must send RTR after durably sealing NERP");
                write_frame(&mut s2, &build_esid("00", "")).await.unwrap();
            }
        });

        let nerp_orig = engine
            .send_message(&nerp_conn, "SFNA13_NERP.EDI", "application/EDIFACT", b"NERP_CASE")
            .await
            .unwrap();
        assert_eq!(nerp_orig.status, MessageStatus::Failed);
        assert_eq!(nerp_orig.receipt_status.as_deref(), Some("OFTP2_ERROR"));

        let nerp_retry = engine
            .retry_outbound_from_vault(&nerp_conn, &nerp_orig, engine.place_for_job(&nerp_conn, &nerp_orig).await.unwrap())
            .await
            .unwrap();
        nerp_peer_task.await.unwrap();
        assert_eq!(
            nerp_retry.receipt_status.as_deref(),
            Some("NERP_RECEIVED"),
            "Inline NERP collected on SFNA 13 CD turn MUST be preserved as NERP_RECEIVED (never overwritten by OFTP2_ERROR)!"
        );
        assert!(
            vault
                .read_file(nerp_retry.vault_dir.as_deref().unwrap(), "signed_receipt.bin").await
                .unwrap()
                .is_some(),
            "NERP frame must be sealed in document vault"
        );
        let nerp_orig_after = db.get_message(&nerp_orig.id).unwrap().unwrap();
        assert_eq!(nerp_orig_after.receipt_type.as_deref(), Some("RETRY_SUPERSEDED"));

        // 7. Verify corrupted raw_wire.bin in OFTP2 vault fails closed BEFORE creating a retry DB row!
        let count_before = db.list_messages(&Default::default()).unwrap().len();
        std::fs::write(
            dir.join("vault")
                .join(nerp_orig.vault_dir.as_deref().unwrap())
                .join("raw_wire.bin"),
            b"WRONG",
        )
        .unwrap();
        let tamper_err = engine
            .retry_outbound_from_vault(&nerp_conn, &nerp_orig, engine.place_for_job(&nerp_conn, &nerp_orig).await.unwrap())
            .await
            .expect_err("tampered OFTP2 raw_wire.bin MUST fail closed");
        assert!(
            format!("{:#}", tamper_err)
                .to_ascii_lowercase()
                .contains("integrity failure"),
            "unexpected error: {:#}",
            tamper_err
        );
        assert_eq!(
            db.list_messages(&Default::default()).unwrap().len(),
            count_before,
            "corrupted OFTP2 vault retry must not create a new DB message row"
        );

        // 8. Verify delayed unsigned Async EERP is REJECTED when original SFID required signed EERP,
        //    even if `conn.oftp2_sign_eerp` was later toggled to `false`!
        let mut unsigned_eerp_orig = nerp_orig.clone();
        unsigned_eerp_orig.id = Uuid::now_v7().to_string();
        unsigned_eerp_orig.message_id = "oftp2-SIGNREQ.EDI-20261222-2359590001".into();
        unsigned_eerp_orig.filename = "SIGNREQ.EDI".into();
        unsigned_eerp_orig.status = MessageStatus::Sent;
        unsigned_eerp_orig.receipt_status = Some("AWAITING_ASYNC_EERP".into());
        unsigned_eerp_orig.receipt_type = Some("OFTP2-EERP".into());
        unsigned_eerp_orig.headers.insert("OFTP2-Sign-EERP".into(), "Y".into());
        db.upsert_message(&unsigned_eerp_orig).unwrap();

        let mut downgraded_oftp2 = nerp_conn.clone();
        downgraded_oftp2.oftp2_sign_eerp = false;
        let mut dsn_raw = [b' '; 26];
        dsn_raw[..11].copy_from_slice(b"SIGNREQ.EDI");
        let date_raw = *b"20261222";
        let time_raw = *b"2359590001";
        let user_raw = [b' '; 8];
        let mut dest_raw = [b' '; 25];
        let orig_sender = ascii_trunc(&unsigned_eerp_orig.sender_id, 25);
        dest_raw[..orig_sender.len()].copy_from_slice(orig_sender.as_bytes());
        let mut orig_raw = [b' '; 25];
        let orig_recv = ascii_trunc(&unsigned_eerp_orig.receiver_id, 25);
        orig_raw[..orig_recv.len()].copy_from_slice(orig_recv.as_bytes());
        let unsigned_eerp = build_eerp(
            &dsn_raw,
            &date_raw,
            &time_raw,
            &user_raw,
            &dest_raw,
            &orig_raw,
            b"",
            None,
        );
        engine
            .handle_inbound_async_eerp(&downgraded_oftp2, &unsigned_eerp).await
            .unwrap();
        let after_unsigned = db.get_message(&unsigned_eerp_orig.id).unwrap().unwrap();
        assert_eq!(
            after_unsigned.status,
            MessageStatus::Sent,
            "Delayed unsigned EERP MUST NOT mark a signed-EERP transfer Delivered even after conn.oftp2_sign_eerp is disabled!"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn plaintext_only_listener_greets_at_once_and_keeps_every_check() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-plain-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let partner = |ssid: &str, tls: bool, password: Option<&str>| {
            let mut c = crate::test_partner(ssid.into(), Protocol::Oftp2);
            c.oftp2_local_ssid = Some("O0013LOCAL001".into());
            c.oftp2_remote_ssid = Some(ssid.into());
            c.oftp2_password = password.map(Into::into);
            c.oftp2_use_tls = tls;
            db.upsert_connection(&c).unwrap();
            c
        };
        partner("O0013TLS", true, Some("SECRET88"));
        let mut plain = partner("O0013PLAIN", false, Some("SECRET88"));
        plain.enabled = false;
        db.upsert_connection(&plain).unwrap();

        let shared = Oftp2Engine::new(db.clone(), vault, logs).with_strict_asymmetric(true);
        let (stop, stop_rx) = watch::channel(false);
        let mut ports = Vec::new();
        let mut servers = Vec::new();
        for engine in [shared.clone(), shared.with_plaintext_only(true)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            ports.push(listener.local_addr().unwrap().port());
            servers.push(tokio::spawn(Arc::new(engine).start_server_bound_with_shutdown(listener, stop_rx.clone())));
        }
        let (shared_port, plain_port) = (ports[0], ports[1]);

        async fn greeted(port: u16) -> TcpStream {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert!(read_frame(&mut s).await.unwrap().starts_with(b"IODETTE FTP READY"));
            s
        }
        async fn login(port: u16, ssid: &str, password: &str) -> Vec<u8> {
            let mut s = greeted(port).await;
            write_frame(&mut s, &build_ssid(ssid, password, 1024, 10)).await.unwrap();
            read_frame(&mut s).await.unwrap()
        }

        // Every enabled partner uses TLS: closed without a greeting
        let mut refused = TcpStream::connect(("127.0.0.1", plain_port)).await.unwrap();
        let mut got = Vec::new();
        refused.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "greeted although every partner uses TLS");

        plain.enabled = true;
        db.upsert_connection(&plain).unwrap();
        partner("O0013NOPASS", false, None);

        // The shared port still waits for a TLS hello, the plaintext one does not
        let begun = tokio::time::Instant::now();
        assert_eq!(login(plain_port, "O0013PLAIN", "SECRET88").await[0], b'X');
        assert!(begun.elapsed() < Duration::from_millis(1500), "greeted after {:?}", begun.elapsed());
        let begun = tokio::time::Instant::now();
        assert_eq!(login(shared_port, "O0013PLAIN", "SECRET88").await[0], b'X');
        assert!(begun.elapsed() >= Duration::from_millis(2000), "greeted after {:?}", begun.elapsed());

        assert!(login(plain_port, "O0013TLS", "SECRET88").await.starts_with(b"F04"), "TLS partner let in without TLS");
        assert!(login(plain_port, "O0013PLAIN", "WRONG").await.starts_with(b"F04"));
        assert!(login(plain_port, "O0013NOPASS", "").await.starts_with(b"F04"));
        assert!(login(plain_port, "O0013LOCAL001", "SECRET88").await.starts_with(b"F03"));

        // A TLS client gets the greeting and then a closed connection, not a hang
        let mut tls = greeted(plain_port).await;
        tls.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00]).await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut [0u8; 1])).await.expect("connection left open");
        assert!(matches!(end, Ok(0) | Err(_)));

        // Shutdown waits for a session on the plaintext port
        let mut open = greeted(plain_port).await;
        write_frame(&mut open, &build_ssid("O0013PLAIN", "SECRET88", 1024, 10)).await.unwrap();
        assert_eq!(read_frame(&mut open).await.unwrap()[0], b'X');
        stop.send(true).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!servers[1].is_finished());
        write_frame(&mut open, &build_esid("00", "")).await.unwrap();
        for s in servers {
            s.await.unwrap().unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_ends_partners_without_a_command_and_waits_for_the_rest() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-shutdown-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let mut conn = crate::test_partner("Shutdown OFTP2".into(), Protocol::Oftp2);
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
        conn.oftp2_password = Some("SECRET88".into());
        conn.require_signed = false;
        conn.require_encrypted = false;
        db.upsert_connection(&conn).unwrap();
        let engine = Arc::new(Oftp2Engine::new(db.clone(), vault, logs));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop, stop_rx) = watch::channel(false);
        let srv = tokio::spawn(engine.start_server_bound_with_shutdown(listener, stop_rx));

        async fn connect(port: u16, login: bool) -> TcpStream {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            assert!(read_frame(&mut s).await.unwrap().starts_with(b"IODETTE FTP READY"));
            if login {
                write_frame(&mut s, &build_ssid("O0013PARTNER1", "SECRET88", 1024, 10)).await.unwrap();
                assert_eq!(read_frame(&mut s).await.unwrap()[0], b'X');
            }
            s
        }
        async fn send_file(s: &mut TcpStream, dsn: &str, time: &str) {
            let body = b"UNA:+.? '\nUNB+UNOC:3+A+B+261222:1200+1'\n";
            let sfid = build_sfid(dsn, "20261222", time, "O0013LOCAL001", "O0013PARTNER1", body.len(), body.len(), "00", "00", '0', '0', false);
            write_frame(s, &sfid).await.unwrap();
            assert_eq!(read_frame(s).await.unwrap()[0], b'2');
            for df in encode_data_frames(body, 1024) {
                write_frame(s, &df).await.unwrap();
            }
            write_frame(s, format!("T{:017}{:017}", 0u64, body.len()).as_bytes()).await.unwrap();
            assert_eq!(read_frame(s).await.unwrap()[0], b'4');
        }

        let mut silent = connect(port, false).await;
        let mut logged_in = connect(port, true).await;
        let mut working = connect(port, true).await;
        send_file(&mut working, "FIRST.EDI", "1200010000").await;
        tokio::time::sleep(SHUTDOWN_QUIET).await;

        let begun = Instant::now();
        stop.send(true).unwrap();
        for s in [&mut silent, &mut logged_in] {
            assert!(read_frame(s).await.unwrap().starts_with(b"F05"), "expected a clean ESID");
        }
        assert!(begun.elapsed() < Duration::from_millis(900), "idle partners were ended after {:?}", begun.elapsed());

        // Between two files, and with EERPs still owed, the partner may take its time
        let pause = SHUTDOWN_QUIET + Duration::from_millis(700);
        tokio::time::sleep(pause).await;
        send_file(&mut working, "SECOND.EDI", "1200020000").await;
        tokio::time::sleep(pause).await;
        write_frame(&mut working, b"R").await.unwrap();
        for _ in 0..2 {
            assert_eq!(read_frame(&mut working).await.unwrap()[0], b'E');
            write_frame(&mut working, b"P").await.unwrap();
        }
        assert_eq!(read_frame(&mut working).await.unwrap()[0], b'R');
        assert!(!srv.is_finished());
        write_frame(&mut working, &build_esid("00", "")).await.unwrap();
        srv.await.unwrap().unwrap();
        assert!(db.list_pending_oftp2_eerps(&conn.id, &[]).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn large_sends_take_turns_but_not_while_waiting_for_the_partner() {
        use std::time::Duration;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-oftp2-turns-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let engine = Arc::new(Oftp2Engine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap()));
        // A partner that accepts the connection and never says anything.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = crate::test_partner("Silent".into(), Protocol::Oftp2);
        (conn.require_signed, conn.require_encrypted, conn.oftp2_use_tls) = (false, false, false);
        (conn.local_cert_alias, conn.partner_cert_alias) = (None, None);
        conn.oftp2_port = Some(silent.local_addr().unwrap().port());
        db.upsert_connection(&conn).unwrap();

        let _alone = TURNS.lock().await;
        let turns = all_turns().await;
        let count = turns.len();
        let send = tokio::spawn(async move { engine.send_message(&conn, "BIG.EDI", "application/EDIFACT", &vec![b'x'; 2 << 20]).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(db.list_messages(&Default::default()).unwrap().is_empty(), "it did not wait for a turn");
        drop(turns);
        let _partner = tokio::time::timeout(Duration::from_secs(20), silent.accept()).await.unwrap().unwrap();
        assert_eq!(all_turns().await.len(), count, "it kept its turn");
        assert!(!send.is_finished());
        send.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// For tests that take every turn.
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
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-oftp2-lost-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let panics = Arc::new(AtomicBool::new(false));
        let p = panics.clone();
        let engine = Oftp2Engine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap())
            .with_inbound_hook(Arc::new(move |_, _| assert!(!p.load(SeqCst), "on purpose")));
        let engine = Arc::new(engine);
        let mut conn = crate::test_partner("Partner".into(), Protocol::Oftp2);
        (conn.require_signed, conn.require_encrypted, conn.oftp2_use_tls, conn.oftp2_sign_eerp) = (false, false, false, false);
        (conn.local_cert_alias, conn.partner_cert_alias) = (None, None);
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
        conn.oftp2_password = Some("SECRET88".into());
        db.upsert_connection(&conn).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(engine.start_server_bound(listener));

        // Sends 2 MB and returns the connection without waiting for the answer.
        let send = |name: &'static str| async move {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &build_ssid("O0013PARTNER1", "SECRET88", DEFAULT_OFTP2_SDEB, DEFAULT_OFTP2_CREDIT)).await.unwrap();
            read_frame(&mut stream).await.unwrap();
            let body = vec![b'x'; 2 << 20];
            let sfid = build_sfid(name, "20261222", "2115000001", "O0013LOCAL001", "O0013PARTNER1", body.len(), body.len(), "00", "00", '0', '0', false);
            write_frame(&mut stream, &sfid).await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'2')); // SFPA
            let frames = encode_data_frames(&body, DEFAULT_OFTP2_SDEB);
            for (i, df) in frames.iter().enumerate() {
                write_frame(&mut stream, df).await.unwrap();
                if (i + 1) % DEFAULT_OFTP2_CREDIT as usize == 0 {
                    assert_eq!(read_frame(&mut stream).await.unwrap().first(), Some(&b'C')); // CDT
                }
            }
            write_frame(&mut stream, format!("T{:017}{:017}", 0u64, body.len()).as_bytes()).await.unwrap();
            stream
        };

        let _alone = TURNS.lock().await;
        let turns = all_turns().await;
        let count = turns.len();
        drop(send("GONE.EDI").await);
        drop(turns);
        panics.store(true, SeqCst);
        assert!(read_frame(&mut send("PANICS.EDI").await).await.is_err(), "the session ends");
        panics.store(false, SeqCst);

        assert_eq!(read_frame(&mut send("OK.EDI").await).await.unwrap().first(), Some(&b'4')); // EFPA
        assert_eq!(all_turns().await.len(), count, "a turn is lost");
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_ends_silent_tls_handshake_at_once() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-oftp2-tls-shutdown-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let cert = nordgrid_crypto::certs::generate_x509_ecdsa("oftp2-local", "localhost", "Test", 365, "x509_local").unwrap();
        db.upsert_certificate(&cert).unwrap();
        let mut conn = crate::test_partner("TLS Shutdown OFTP2".into(), Protocol::Oftp2);
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
        conn.oftp2_password = Some("SECRET88".into());
        conn.oftp2_use_tls = true;
        conn.local_cert_alias = Some("oftp2-local".into());
        db.upsert_connection(&conn).unwrap();

        let engine = Arc::new(Oftp2Engine::new(db, vault, logs).with_strict_asymmetric(true));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop, stop_rx) = watch::channel(false);
        let srv = tokio::spawn(engine.start_server_bound_with_shutdown(listener, stop_rx));

        let _silent_tls = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tokio::time::sleep(SHUTDOWN_QUIET).await;

        let begun = Instant::now();
        stop.send(true).unwrap();
        srv.await.unwrap().unwrap();
        assert!(begun.elapsed() < Duration::from_millis(900), "silent TLS client held shutdown for {:?}", begun.elapsed());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_receipt_arrives_after_those_of_many_other_sessions() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-oftp2-many-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let engine = Oftp2Engine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap());
        let partner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = crate::test_partner("Busy".into(), Protocol::Oftp2);
        (conn.require_signed, conn.require_encrypted, conn.oftp2_use_tls, conn.oftp2_sign_eerp) = (false, false, false, false);
        (conn.local_cert_alias, conn.partner_cert_alias) = (None, None);
        conn.oftp2_host = Some("127.0.0.1".into());
        conn.oftp2_port = Some(partner.local_addr().unwrap().port());
        conn.oftp2_local_ssid = Some("O0013LOCAL001".into());
        conn.oftp2_remote_ssid = Some("O0013PARTNER1".into());
        db.upsert_connection(&conn).unwrap();

        let serve = tokio::spawn(async move {
            let (mut stream, _) = partner.accept().await.unwrap();
            write_frame(&mut stream, b"IODETTE FTP READY \r").await.unwrap();
            read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &build_ssid("O0013PARTNER1", "", DEFAULT_OFTP2_SDEB, DEFAULT_OFTP2_CREDIT)).await.unwrap();
            let file = parse_sfid(&read_frame(&mut stream).await.unwrap()).unwrap();
            write_frame(&mut stream, format!("2{:017}", 0).as_bytes()).await.unwrap();
            while read_frame(&mut stream).await.unwrap()[0] != b'T' {}
            write_frame(&mut stream, b"4Y").await.unwrap();
            assert_eq!(read_frame(&mut stream).await.unwrap()[0], b'R');
            let receipt = |dsn: &[u8; 26]| build_eerp(dsn, &file.date_raw, &file.time_raw, &file.user_raw, &file.orig_raw, &file.dest_raw, &[], None);
            for _ in 0..300 {
                write_frame(&mut stream, &receipt(b"ANOTHER.EDI               ")).await.unwrap();
                if !read_frame(&mut stream).await.is_ok_and(|f| f[0] == b'P') {
                    return;
                }
            }
            write_frame(&mut stream, &receipt(&file.dsn_raw)).await.unwrap();
            let _ = read_frame(&mut stream).await;
            let _ = write_frame(&mut stream, b"R").await;
            let _ = read_frame(&mut stream).await;
        });
        let sent = engine.send_message(&conn, "MINE.EDI", "application/EDIFACT", b"UNB+UNOC:3+A+B+261222:2115+1'").await.unwrap();
        assert_eq!(sent.status, MessageStatus::Delivered, "{:?} {:?}", sent.receipt_status, sent.error_message);
        serve.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
