use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use nordgrid_core::db::Database;
use nordgrid_core::edi::{generate_edifact_contrl, summarize};
use nordgrid_core::ip_filter::{ip_matches_allowlist, normalize_ip};
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::{
    Direction, InboundHook, MessageRecord, MessageStatus, PartnerConnection, Protocol,
};
use nordgrid_core::offload::{large_document, off_workers};
use nordgrid_core::places::{PartnerPlaces, Refused, Visit, closed_by_partner};
use nordgrid_core::vault::{WormVault, sha256_hex};
use russh::client::DisconnectReason;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Disconnect};
use russh_sftp::client::SftpSession as ClientSftpSession;
use russh_sftp::protocol::{
    SftpHandle,
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File as StdFile};
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, oneshot, watch};
use tokio::task::JoinSet;
use uuid::Uuid;

/// Crash-safe atomic staging into an SFTP connection's `/outbound` pickup folder.
/// Uses a unique temp file + file `sync_all()` + atomic rename + parent directory `sync_all()`.
pub fn stage_outbound_file_in_root(
    storage_root: &Path,
    sftp_conn_id: &str,
    filename: &str,
    payload: &[u8],
) -> Result<PathBuf> {
    let out_dir = storage_root.join(sanitize_name(sftp_conn_id)).join("outbound");
    fs::create_dir_all(&out_dir)?;
    let safe = sanitize_name(filename);
    let uniq = Uuid::new_v4().simple().to_string();
    let tmp = out_dir.join(format!(".{}.{}.tmp", safe, &uniq[..12]));
    let final_path = out_dir.join(&safe);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(payload)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &final_path)?;
    if let Ok(dir) = StdFile::open(&out_dir) {
        let _ = dir.sync_all();
    }
    Ok(final_path)
}

/// Returns true for common SFTP client temporary upload extensions (`.tmp`, `.filepart`, `.part`, `.partial`).
fn is_staging_vpath(vpath: &str) -> bool {
    let lower = vpath.to_ascii_lowercase();
    lower.ends_with(".tmp")
        || lower.ends_with(".filepart")
        || lower.ends_with(".part")
        || lower.ends_with(".partial")
}

/// Optional callback invoked whenever Fail2Ban auto-bans a source IP.
pub type BanHook = Arc<dyn Fn(BannedIpEntry) + Send + Sync>;

pub const SHIELD_MAX_FAILURES: usize = 5;
pub const SHIELD_WINDOW_SECS: i64 = 300;
pub const SHIELD_BASE_BAN_SECS: i64 = 900;
pub const SHIELD_MAX_CONCURRENT_PER_IP: usize = 8;
/// Maximum in-memory SFTP file size (64 MiB — matches AS2/OFTP2 DoS ceiling).
pub const MAX_SFTP_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum aggregate in-memory buffer budget across all open handles in a single SFTP session (64 MiB).
pub const MAX_SFTP_SESSION_BYTES: usize = 64 * 1024 * 1024;
/// Maximum simultaneously open SFTP file/directory handles per SSH session.
pub const MAX_SFTP_OPEN_HANDLES: usize = 64;
/// A folder listing is sent in messages of about this size. OpenSSH disconnects on any message above 256 KiB,
/// and some other clients accept less.
const SFTP_LIST_PAGE_BYTES: usize = 64 * 1024;

/// Time limits of an outbound push.
#[derive(Debug, Clone, Copy)]
struct PushLimits {
    /// For connecting and logging in, for every single SFTP request, and for how long an upload may go
    /// without the partner confirming anything.
    io: Duration,
    /// For the whole upload, on top of the time the file needs at `MIN_PUSH_BYTES_PER_SEC`.
    upload: Duration,
    /// For a push that is still running when the gateway shuts down.
    shutdown: Duration,
    /// For removing the temp file from the partner after a failed upload.
    cleanup: Duration,
}

/// `shutdown` + `cleanup` must fit in the 12 s the worker waits for running sends on shutdown.
const PUSH_LIMITS: PushLimits = PushLimits {
    io: Duration::from_secs(30),
    upload: Duration::from_secs(60),
    shutdown: Duration::from_secs(5),
    cleanup: Duration::from_secs(5),
};
/// Size of one SFTP write, as in OpenSSH's client: every server takes it. The library's default of about 256 KB
/// leaves no room for the packet header on servers such as Apache MINA.
const PUSH_WRITE_BYTES: usize = 32 * 1024;
/// Writes under way at once, so 2 MB in total.
const PUSH_CONCURRENT_WRITES: usize = 64;
/// Slowest average speed (100 kbit/s) an upload may have, so a partner that trickles cannot hold a push for ever.
const MIN_PUSH_BYTES_PER_SEC: u64 = 12_500;
/// On shutdown, a session without work is ended once its client has been silent this long. A client that is
/// on its way to its next request (login, listing, next file) answers within a round trip or two, also over satellite.
const SHUTDOWN_QUIET: Duration = Duration::from_secs(2);
/// The same for a session that has opened a file: the client may still be busy with it on its side before it sends the
/// next one, or deletes what it downloaded. As long as the whole drain, so it never gets less time than that.
const SHUTDOWN_QUIET_AFTER_FILE: Duration = SHUTDOWN_DRAIN;
/// How long a shutdown waits for sessions with work.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(10);
/// How long a shutdown waits for a client to close its side after the SSH disconnect message.
const DISCONNECT_WAIT: Duration = Duration::from_secs(1);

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

#[derive(Debug, Clone, Serialize)]
pub struct BannedIpEntry {
    pub ip: String,
    pub reason: String,
    pub failures: usize,
    pub offense_count: u32,
    pub banned_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub remaining_secs: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShieldSnapshot {
    pub max_failures: usize,
    pub window_secs: i64,
    pub base_ban_secs: i64,
    pub max_concurrent_per_ip: usize,
    pub total_tcp_drops: u64,
    pub total_auth_failures: u64,
    pub active_bans: Vec<BannedIpEntry>,
}

#[derive(Debug, Clone)]
struct BanRecord {
    reason: String,
    failures: usize,
    offense_count: u32,
    banned_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

/// Built-in Fail2Ban & Pre-Handshake TCP Gate for SFTP brute-force & connection-flood defense.
#[derive(Default)]
pub struct BruteForceShield {
    failures: StdMutex<HashMap<IpAddr, VecDeque<DateTime<Utc>>>>,
    bans: StdMutex<HashMap<IpAddr, BanRecord>>,
    offenses: StdMutex<HashMap<IpAddr, u32>>,
    active_conns: StdMutex<HashMap<IpAddr, usize>>,
    total_tcp_drops: AtomicU64,
    total_auth_failures: AtomicU64,
}

impl BruteForceShield {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn check_banned(&self, peer_ip: IpAddr) -> Option<BannedIpEntry> {
        let ip = normalize_ip(peer_ip);
        let now = Utc::now();
        let mut bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
        bans.retain(|_, v| v.expires_at > now);
        bans.get(&ip).map(|b| BannedIpEntry {
            ip: ip.to_string(),
            reason: b.reason.clone(),
            failures: b.failures,
            offense_count: b.offense_count,
            banned_at: b.banned_at,
            expires_at: b.expires_at,
            remaining_secs: (b.expires_at - now).num_seconds().max(0),
        })
    }

    pub fn try_acquire_slot(self: &Arc<Self>, peer_ip: IpAddr) -> Option<ConnSlotGuard> {
        let ip = normalize_ip(peer_ip);
        let mut map = self.active_conns.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(ip).or_insert(0);
        if *count >= SHIELD_MAX_CONCURRENT_PER_IP {
            self.total_tcp_drops.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *count += 1;
        Some(ConnSlotGuard {
            shield: self.clone(),
            ip,
        })
    }

    pub fn record_tcp_drop(&self) {
        self.total_tcp_drops.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a failed auth attempt; returns `Some(BannedIpEntry)` if this attempt triggered an auto-ban.
    pub fn record_auth_failure(&self, peer_ip: IpAddr, reason: &str) -> Option<BannedIpEntry> {
        let ip = normalize_ip(peer_ip);
        self.total_auth_failures.fetch_add(1, Ordering::Relaxed);
        let now = Utc::now();
        let cutoff = now - chrono::Duration::seconds(SHIELD_WINDOW_SECS);

        let mut fail_map = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let q = fail_map.entry(ip).or_default();
        while q.front().map(|t| *t < cutoff).unwrap_or(false) {
            q.pop_front();
        }
        q.push_back(now);
        let count = q.len();

        if count >= SHIELD_MAX_FAILURES {
            q.clear();
            let mut off_map = self.offenses.lock().unwrap_or_else(|e| e.into_inner());
            let offense = off_map.entry(ip).or_insert(0);
            *offense = (*offense + 1).min(4);
            let mult = 1_i64 << (*offense - 1); // 15m -> 30m -> 60m -> 120m
            let ban_secs = SHIELD_BASE_BAN_SECS * mult;
            let expires_at = now + chrono::Duration::seconds(ban_secs);
            let rec = BanRecord {
                reason: reason.to_string(),
                failures: count,
                offense_count: *offense,
                banned_at: now,
                expires_at,
            };
            self.bans.lock().unwrap_or_else(|e| e.into_inner()).insert(ip, rec.clone());
            return Some(BannedIpEntry {
                ip: ip.to_string(),
                reason: rec.reason,
                failures: rec.failures,
                offense_count: rec.offense_count,
                banned_at: rec.banned_at,
                expires_at: rec.expires_at,
                remaining_secs: ban_secs,
            });
        }
        None
    }

    pub fn record_auth_success(&self, peer_ip: IpAddr) {
        let ip = normalize_ip(peer_ip);
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip);
    }

    pub fn unban_ip(&self, ip_str: &str) -> bool {
        let Ok(parsed) = ip_str.trim().parse::<IpAddr>() else {
            return false;
        };
        let ip = normalize_ip(parsed);
        let removed = self.bans.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip).is_some();
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip);
        self.offenses.lock().unwrap_or_else(|e| e.into_inner()).remove(&ip);
        removed
    }

    pub fn clear_all(&self) {
        self.bans.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.failures.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.offenses.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn snapshot(&self) -> ShieldSnapshot {
        let now = Utc::now();
        let mut bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
        bans.retain(|_, v| v.expires_at > now);
        let mut active_bans: Vec<BannedIpEntry> = bans
            .iter()
            .map(|(ip, b)| BannedIpEntry {
                ip: ip.to_string(),
                reason: b.reason.clone(),
                failures: b.failures,
                offense_count: b.offense_count,
                banned_at: b.banned_at,
                expires_at: b.expires_at,
                remaining_secs: (b.expires_at - now).num_seconds().max(0),
            })
            .collect();
        active_bans.sort_by(|a, b| b.banned_at.cmp(&a.banned_at));
        ShieldSnapshot {
            max_failures: SHIELD_MAX_FAILURES,
            window_secs: SHIELD_WINDOW_SECS,
            base_ban_secs: SHIELD_BASE_BAN_SECS,
            max_concurrent_per_ip: SHIELD_MAX_CONCURRENT_PER_IP,
            total_tcp_drops: self.total_tcp_drops.load(Ordering::Relaxed),
            total_auth_failures: self.total_auth_failures.load(Ordering::Relaxed),
            active_bans,
        }
    }
}

pub struct ConnSlotGuard {
    shield: Arc<BruteForceShield>,
    ip: IpAddr,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.shield.active_conns.lock() {
            if let Some(c) = map.get_mut(&self.ip) {
                if *c <= 1 {
                    map.remove(&self.ip);
                } else {
                    *c -= 1;
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct SftpEngine {
    pub db: Database,
    pub vault: WormVault,
    pub logs: LogHub,
    pub storage_root: PathBuf,
    pub shield: Arc<BruteForceShield>,
    pub inbound_hook: Option<InboundHook>,
    pub ban_hook: Option<BanHook>,
    /// When true (production mode), requires explicit `sftp_host_key_alias` pin on outbound SFTP connections.
    pub strict_host_key: bool,
    /// When true, commits inbound `messages` and Corner-4 delivery jobs in one atomic SQLite transaction.
    pub transactional_corner4: bool,
    /// Per-(connection_id, filename) async locks serializing concurrent same-name SFTP uploads/renames.
    ingest_locks: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    pub places: PartnerPlaces,
    push_limits: PushLimits,
    /// Tells running outbound pushes that the gateway is shutting down.
    shutdown: Option<watch::Receiver<bool>>,
}

impl SftpEngine {
    pub fn new(db: Database, vault: WormVault, logs: LogHub, storage_root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&storage_root)?;
        Ok(Self {
            db,
            vault,
            logs,
            storage_root,
            shield: BruteForceShield::new(),
            inbound_hook: None,
            ban_hook: None,
            strict_host_key: false,
            transactional_corner4: false,
            ingest_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            places: PartnerPlaces::default(),
            push_limits: PUSH_LIMITS,
            shutdown: None,
        })
    }

    fn ingest_lock(&self, conn_id: &str, filename: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = format!("{}:{}", conn_id, filename);
        let mut map = self.ingest_locks.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() > 1024 {
            map.retain(|_, v| Arc::strong_count(v) > 1);
        }
        map.entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub fn with_inbound_hook(mut self, hook: InboundHook) -> Self {
        self.inbound_hook = Some(hook);
        self
    }

    pub fn with_ban_hook(mut self, hook: BanHook) -> Self {
        self.ban_hook = Some(hook);
        self
    }

    pub fn with_strict_host_key(mut self, strict: bool) -> Self {
        self.strict_host_key = strict;
        self
    }

    pub fn with_transactional_corner4(mut self, enabled: bool) -> Self {
        self.transactional_corner4 = enabled;
        self
    }

    /// Lets outbound pushes that are still running shortly after shutdown fail cleanly, so they are retried after the restart.
    pub fn with_shutdown(mut self, shutdown: watch::Receiver<bool>) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    /// Resolves when a push has to give up because the gateway is shutting down.
    async fn shutdown_deadline(&self) {
        if let Some(mut rx) = self.shutdown.clone() {
            if rx.wait_for(|stop| *stop).await.is_ok() {
                return tokio::time::sleep(self.push_limits.shutdown).await;
            }
        }
        std::future::pending().await
    }

    /// Atomically stages a received payload into a partner's `/outbound` pickup folder for ERP SFTP polling.
    pub fn stage_outbound_file(&self, conn: &PartnerConnection, filename: &str, payload: &[u8]) -> Result<PathBuf> {
        stage_outbound_file_in_root(&self.storage_root, &conn.id, filename, payload)
    }

    /// Spawn the live embedded cross-platform SSH/SFTP server with a Pre-SSH-Handshake TCP Gate:
    /// Drops banned IPs, non-whitelisted global IPs, and connection floods BEFORE SSH banner/KEX!
    pub async fn start_server(self: Arc<Self>, bind_addr: &str) -> Result<()> {
        let (_tx, rx) = watch::channel(false);
        self.start_server_with_shutdown(bind_addr, rx).await
    }

    pub async fn start_server_with_shutdown(
        self: Arc<Self>,
        bind_addr: &str,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let addr: SocketAddr = bind_addr.parse().context("invalid SFTP bind address")?;
        let listener = TcpListener::bind(addr).await.context("bind SFTP TCP listener")?;
        self.start_server_bound_with_shutdown(listener, shutdown_rx).await
    }

    /// Serves SFTP over a pre-bound `TcpListener` (enables deterministic ephemeral port allocation for per-customer sandboxes).
    pub async fn start_server_bound(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let (_tx, rx) = watch::channel(false);
        self.start_server_bound_with_shutdown(listener, rx).await
    }

    pub async fn start_server_bound_with_shutdown(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        let host_key = self.load_or_create_host_key()?;
        let mut config = russh::server::Config::default();
        config.auth_rejection_time = Duration::from_millis(800);
        config.auth_rejection_time_initial = Some(Duration::from_secs(0));
        config.inactivity_timeout = Some(Duration::from_secs(120));
        config.keys = vec![host_key];
        let config = Arc::new(config);

        let addr = listener.local_addr().context("read bound SFTP local_addr")?;
        self.logs.info(
            "SFTP",
            "nordgrid_sftp::server",
            None,
            format!(
                "Embedded cross-platform SFTP server listening on {} (Pre-Handshake TCP Gate + Fail2Ban {}/{}s)",
                addr, SHIELD_MAX_FAILURES, SHIELD_WINDOW_SECS
            ),
        );

        let mut active_sessions: JoinSet<()> = JoinSet::new();
        loop {
            while active_sessions.try_join_next().is_some() {}
            let accept_res = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        self.logs.info(
                            "SFTP",
                            "nordgrid_sftp::server",
                            None,
                            format!("SFTP server on {} draining {} active session(s) on shutdown", addr, active_sessions.len()),
                        );
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };
            let (stream, peer) = match accept_res {
                Ok(v) => v,
                Err(e) => {
                    self.logs.warn("SFTP", "nordgrid_sftp::server", None, format!("TCP accept error: {}", e));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };

            let peer_ip = normalize_ip(peer.ip());

            // PRE-HANDSHAKE GATE 1: Drop banned brute-force IPs BEFORE SSH banner / KEX!
            if let Some(ban) = self.shield.check_banned(peer_ip) {
                self.shield.record_tcp_drop();
                self.logs.warn(
                    "SFTP",
                    "nordgrid_sftp::shield",
                    None,
                    format!(
                        "SFTP TCP_DROPPED (pre-handshake): banned peer {} ({}s remaining; reason={})",
                        peer_ip, ban.remaining_secs, ban.reason
                    ),
                );
                drop(stream);
                continue;
            }

            // PRE-HANDSHAKE GATE 2: Drop non-whitelisted global IPs BEFORE SSH banner / KEX!
            let global_ips = match self.db.get_sftp_global_allowed_ips() {
                Ok(ips) => ips,
                Err(e) => {
                    self.logs.error("SFTP", "nordgrid_sftp::ip_filter", None, format!("SFTP TCP_DROPPED: cannot read the IP allowlist: {e:#}"));
                    continue;
                }
            };
            if !global_ips.is_empty() && !ip_matches_allowlist(peer_ip, &global_ips) {
                self.shield.record_tcp_drop();
                self.logs.warn(
                    "SFTP",
                    "nordgrid_sftp::ip_filter",
                    None,
                    format!(
                        "SFTP TCP_DROPPED (pre-handshake): peer {} rejected by gateway-wide SFTP IP allowlist {:?}",
                        peer_ip, global_ips
                    ),
                );
                drop(stream);
                continue;
            }

            // PRE-HANDSHAKE GATE 3: Per-IP concurrent connection cap (blocks Slowloris / floods)
            let Some(slot_guard) = self.shield.try_acquire_slot(peer_ip) else {
                self.logs.warn(
                    "SFTP",
                    "nordgrid_sftp::shield",
                    None,
                    format!(
                        "SFTP TCP_DROPPED (pre-handshake): peer {} exceeded max {} concurrent connections",
                        peer_ip, SHIELD_MAX_CONCURRENT_PER_IP
                    ),
                );
                drop(stream);
                continue;
            };

            let _ = stream.set_nodelay(true);
            let cfg = config.clone();
            let engine = self.clone();
            let mut stop = shutdown_rx.clone();
            active_sessions.spawn(async move {
                let _guard = slot_guard;
                let activity = Arc::new(SessionActivity::new());
                let handler = SshSessionHandler {
                    activity: activity.clone(),
                    engine,
                    peer: Some(peer),
                    partner: None,
                    key_refused: false,
                    channels: Arc::new(Mutex::new(HashMap::new())),
                };
                let idle_at_shutdown = async {
                    if stop.wait_for(|v| *v).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                    activity.quiet().await;
                };
                tokio::pin!(idle_at_shutdown);
                let started = tokio::select! {
                    res = russh::server::run_stream(cfg, stream, handler) => res,
                    _ = &mut idle_at_shutdown => return,
                };
                if let Ok(mut session) = started {
                    let handle = session.handle();
                    tokio::select! {
                        _ = &mut session => {}
                        _ = &mut idle_at_shutdown => {
                            let _ = tokio::time::timeout(DISCONNECT_WAIT, async {
                                let _ = handle
                                    .disconnect(Disconnect::ByApplication, "Server is restarting".into(), "en".into())
                                    .await;
                                let _ = session.await;
                            })
                            .await;
                        }
                    }
                }
                // SFTP requests run in their own task: a file may still be on its way to storage after the client hung up
                activity.no_work().await;
            });
        }
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN, async {
            while active_sessions.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }

    fn load_or_create_host_key(&self) -> Result<PrivateKey> {
        if let Some(rec) = self.db.get_certificate_by_alias("nordgrid-sftp-host")? {
            if let Some(ref pem) = rec.pem_key {
                if let Ok(k) = PrivateKey::from_openssh(pem) {
                    return Ok(k);
                }
            }
        }
        let rec = nordgrid_crypto::certs::generate_ssh_ed25519(
            "nordgrid-sftp-host",
            "ssh_host",
            "nordgrid-sftp-host@local",
        )?;
        let pem = rec.pem_key.clone().unwrap();
        self.db.upsert_certificate(&rec)?;
        PrivateKey::from_openssh(&pem).map_err(|e| anyhow!("load generated SSH host key: {}", e))
    }

    /// Outbound SFTP client push: connects over SSH, writes atomically to `<dir>/<file>.tmp` then renames to `<dir>/<file>`.
    pub async fn send_message(
        &self,
        conn: &PartnerConnection,
        filename: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<MessageRecord> {
        let (host, port) = address(conn)?;
        self.push(conn, filename, content_type, payload, self.places.visit(&format!("{host}:{port}"))).await
    }

    /// A place at the partner for a retry job.
    pub async fn place_for_job(&self, conn: &PartnerConnection) -> Result<Visit> {
        let (host, port) = address(conn)?;
        self.places.place_for_job(&format!("{host}:{port}")).await
    }

    /// Sends in a place that is already taken, see [`Self::place_for_job`].
    pub async fn retry_message(
        &self,
        conn: &PartnerConnection,
        filename: &str,
        content_type: &str,
        payload: &[u8],
        place: Visit,
    ) -> Result<MessageRecord> {
        self.push(conn, filename, content_type, payload, place).await
    }

    async fn push(
        &self,
        conn: &PartnerConnection,
        filename: &str,
        content_type: &str,
        payload: &[u8],
        mut visit: Visit,
    ) -> Result<MessageRecord> {
        let env_id = Uuid::now_v7().to_string();
        let message_id = format!("sftp-{}@nordgrid", env_id);
        let now = Utc::now();
        let (host, port) = address(conn)?;
        let user = conn
            .sftp_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("SFTP connection '{}' is missing sftp_username", conn.name))?;
        let pass = conn.sftp_password.as_deref().unwrap_or("");
        let safe_name = sanitize_name(filename);
        let target_dir = conn.sftp_inbound_dir.trim_end_matches('/');
        // Full UUID in temp filename prevents concurrent outbound uploads of the same filename
        // from clobbering each other (UUIDv7 prefix alone only carries timestamp bits and collides!).
        let tmp_remote = format!("{}/.{}.{}.tmp", target_dir, safe_name, env_id);
        let final_remote = format!("{}/{}", target_dir, safe_name);

        // Validate host-key pin BEFORE storing WORM capsule or creating a PENDING DB row (no orphan PENDING rows!)
        let expected_server_key: Option<PublicKey> = if let Some(ref alias) = conn.sftp_host_key_alias {
            if !alias.trim().is_empty() {
                let rec = self
                    .db
                    .get_certificate_by_alias(alias)?
                    .ok_or_else(|| anyhow!("configured SFTP host-key pin '{}' not found in vault", alias))?;
                if !rec.kind.starts_with("ssh_") {
                    anyhow::bail!("SFTP host-key pin '{}' has kind '{}', expected an SSH public key", alias, rec.kind);
                }
                let pk = PublicKey::from_openssh(rec.pem_cert.trim())
                    .map_err(|e| anyhow!("invalid pinned SSH host key '{}': {}", alias, e))?;
                Some(pk)
            } else if self.strict_host_key {
                anyhow::bail!(
                    "SFTP connection '{}' has empty sftp_host_key_alias (host-key pin is required in --production mode)",
                    conn.name
                );
            } else {
                None
            }
        } else if self.strict_host_key {
            anyhow::bail!(
                "SFTP connection '{}' has no sftp_host_key_alias configured (host-key pin is required in --production mode)",
                conn.name
            );
        } else {
            if host != "127.0.0.1" && host != "localhost" && host != "::1" {
                self.logs.warn(
                    "SFTP",
                    "nordgrid_sftp::client",
                    Some(&message_id),
                    format!("Outbound SFTP to '{}:{}' has no sftp_host_key_alias configured (TOFU/unpinned)", host, port),
                );
            }
            None
        };

        let parsed = summarize(payload, content_type);
        let payload_sha = sha256_hex(payload);

        self.logs.info(
            "SFTP",
            "nordgrid_sftp::client",
            Some(&message_id),
            format!("Starting SFTP push to {}@{}:{} -> {} ({} bytes)", user, host, port, final_remote, payload.len()),
        );

        let (vault_dir, _) = self.vault.store_capsule(
            &env_id,
            "SFTP",
            "OUTBOUND",
            &message_id,
            Some(payload),
            payload,
            None,
        )?;

        let mut headers = BTreeMap::new();
        headers.insert("SFTP-Host".into(), format!("{}:{}", host, port));
        headers.insert("SFTP-User".into(), user.into());
        headers.insert("SFTP-Target-Path".into(), final_remote.clone());
        headers.insert("SFTP-Atomic-Rename".into(), "true (.tmp -> final)".into());

        let mut record = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::Sftp,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: message_id.clone(),
            sender_id: conn.local_id.clone(),
            receiver_id: conn.remote_id.clone(),
            filename: safe_name.clone(),
            content_type: content_type.to_string(),
            payload_size: payload.len() as i64,
            payload_sha256: payload_sha,
            doc_format: parsed.doc_format.clone(),
            doc_type: parsed.doc_type.clone(),
            doc_number: parsed.doc_number.clone(),
            control_ref: parsed.control_ref.clone(),
            mic_computed: None,
            mic_received: None,
            cipher_used: Some("SSH-AES256-GCM / ChaCha20".into()),
            digest_used: Some("SHA-256".into()),
            signed: false,
            encrypted: true,
            compressed: false,
            receipt_type: Some("SFTP-ATOMIC-COMMIT".into()),
            receipt_status: Some("CONNECTING".into()),
            vault_dir: Some(vault_dir.clone()),
            error_message: None,
            headers,
            metadata: serde_json::json!({
                "summary_fields": parsed.summary_fields,
                "line_count": parsed.line_count,
                "remote_path": final_remote,
            }),
            created_at: now,
            updated_at: now,
        };
        self.db.upsert_message(&record)?;

        let client_ssh_key: Option<Arc<PrivateKey>> = conn
            .local_cert_alias
            .as_deref()
            .and_then(|alias| self.db.get_certificate_by_alias(alias).ok().flatten())
            .and_then(|rec| rec.pem_key)
            .and_then(|pem| PrivateKey::from_openssh(&pem).ok())
            .map(Arc::new);

        let limits = self.push_limits;
        let push_res: Result<()> = loop {
            if let Err(e) = visit.enter(&self.db, &mut record).await {
                break Err(e);
            }
            let partner_full = Arc::new(AtomicBool::new(false));
            let (connected_tx, mut connected) = watch::channel(true);
            // Dropped when this push is over, see `PushStream::push`
            let (push_tx, _push_running) = oneshot::channel();
            let connect = async {
                let socket = nordgrid_core::net::connect(host, port)
                    .await
                    .map_err(|e| if closed_by_partner(&e) { Refused(e.to_string()).into() } else { anyhow::Error::from(e) })?
                    .into_std()?;
                let _ = socket.set_nodelay(true);
                let hang_up = HangUp(Some(TcpStream::from_std(socket.try_clone()?)?));
                let mut handle = russh::client::connect_stream(
                    Arc::new(russh::client::Config::default()),
                    TcpStream::from_std(socket)?,
                    SftpClientHandler {
                        expected_server_key: expected_server_key.clone(),
                        logs: self.logs.clone(),
                        host_label: format!("{}:{}", host, port),
                        partner_full: partner_full.clone(),
                    },
                )
                .await
                .map_err(|e| if closed_before_login(&e) { Refused(e.to_string()).into() } else { e })?;
                let login = async {
                    let authed = if let Some(priv_key) = client_ssh_key.clone() {
                        let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
                        let res = handle
                            .authenticate_publickey(
                                user,
                                PrivateKeyWithHashAlg::new(priv_key, hash_alg),
                            )
                            .await?;
                        if res.success() {
                            res
                        } else if !pass.is_empty() {
                            handle.authenticate_password(user, pass).await?
                        } else {
                            res
                        }
                    } else if !pass.is_empty() {
                        handle.authenticate_password(user, pass).await?
                    } else {
                        anyhow::bail!("SFTP connection '{}' has neither SSH private key nor password configured", conn.name);
                    };
                    if !authed.success() {
                        anyhow::bail!("SFTP authentication rejected for user '{}'", user);
                    }
                    let channel = handle.channel_open_session().await?;
                    channel.request_subsystem(true, "sftp").await?;
                    let sftp = ClientSftpSession::new_with_config(
                        PushStream { inner: channel.into_stream(), connected: connected_tx, push: push_tx },
                        russh_sftp::client::Config {
                            request_timeout_secs: limits.io.as_secs().max(1),
                            max_concurrent_writes: PUSH_CONCURRENT_WRITES,
                            ..Default::default()
                        },
                    )
                    .await?;
                    anyhow::Ok(sftp)
                };
                let sftp = login
                    .await
                    .map_err(|e| if partner_full.load(Ordering::SeqCst) { Refused(e.to_string()).into() } else { e })?;
                anyhow::Ok((handle, sftp, hang_up))
            };

            let push = async {
                let stopping = || anyhow!("SFTP push to {}:{} stopped because the gateway is shutting down", host, port);
                let mut shutdown = std::pin::pin!(self.shutdown_deadline());
                let limit = visit.time_left(limits.io);
                let (_handle, sftp, mut hang_up) = tokio::select! {
                    r = connect => r?,
                    _ = tokio::time::sleep(limit) => return Err(anyhow!("SFTP connect to {}:{} timed out after {}s", host, port, limit.as_secs())),
                    _ = &mut shutdown => return Err(stopping()),
                };

                visit.logged_in();

                // Atomic upload: write .tmp -> flush -> close -> rename to final path.
                let upload = async {
                    let mut f = sftp
                        .open_with_flags(
                            &tmp_remote,
                            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                        )
                        .await?;
                    for chunk in payload.chunks(PUSH_WRITE_BYTES) {
                        f.write_all(chunk).await?;
                    }
                    f.flush().await?;
                    f.shutdown().await?;
                    drop(f);
                    sftp.rename(&tmp_remote, &final_remote).await?;
                    Ok(())
                };
                let lost = || anyhow!("SFTP connection to {}:{} was lost during the upload", host, port);
                let stalled = || anyhow!("SFTP push to {}:{} made no progress for {}s", host, port, limits.io.as_secs());
                let line = connected.clone();
                // The SFTP client notices both as well, but its errors say little.
                let explain = |e: anyhow::Error| match e.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
                    _ if line.has_changed().is_err() || !*line.borrow() => lost(),
                    Some(std::io::ErrorKind::TimedOut) => stalled(),
                    _ if matches!(e.downcast_ref(), Some(russh_sftp::client::error::Error::Timeout)) => stalled(),
                    _ => e,
                };
                let no_progress = async {
                    loop {
                        match tokio::time::timeout(limits.io, connected.changed()).await {
                            Ok(Ok(())) if *connected.borrow_and_update() => {}
                            Ok(_) => return lost(),
                            Err(_) => return stalled(),
                        }
                    }
                };
                let max_upload = limits.upload + Duration::from_secs(payload.len() as u64 / MIN_PUSH_BYTES_PER_SEC);
                let upload_res: Result<()> = tokio::select! {
                    biased;
                    r = upload => r.map_err(explain),
                    e = no_progress => Err(e),
                    _ = tokio::time::sleep(max_upload) => Err(anyhow!("SFTP push to {}:{} was too slow, stopped after {}s", host, port, max_upload.as_secs())),
                    _ = &mut shutdown => Err(stopping()),
                };
                if upload_res.is_ok() {
                    hang_up.0 = None;
                } else if *connected.borrow() {
                    // Best-effort, so OpenSSH partners don't accumulate stray temp files.
                    let _ = tokio::time::timeout(limits.cleanup, sftp.remove_file(&tmp_remote)).await;
                }
                let _ = sftp.close().await;
                upload_res
            };
            match push.await.map_err(|e| e.downcast::<Refused>()) {
                Ok(()) => break Ok(()),
                Err(Ok(why)) => visit.refused(why),
                Err(Err(e)) => break Err(e),
            }
        };
        drop(visit);

        match push_res {
            Ok(()) => {
                let receipt = format!(
                    "SFTP-ATOMIC-COMMIT\nHost: {}:{}\nUser: {}\nRemotePath: {}\nBytes: {}\nSHA256: {}\nTimestamp: {}\n",
                    host, port, user, final_remote, payload.len(), record.payload_sha256, Utc::now().to_rfc3339()
                );
                self.vault.update_receipt(&vault_dir, receipt.as_bytes()).await?;
                record.status = MessageStatus::Delivered;
                record.receipt_status = Some("COMMITTED_ATOMIC_RENAME".into());
                record.updated_at = Utc::now();
                self.db.save_message(&record, "DELIVERED", format!("Atomic SFTP upload committed at {}", final_remote))?;
                self.logs.info("SFTP", "nordgrid_sftp::client", Some(&message_id), format!("SFTP DELIVERED to {} ({})", conn.name, final_remote));
            }
            Err(e) => {
                record.status = MessageStatus::Failed;
                record.receipt_status = Some("SFTP_ERROR".into());
                record.error_message = Some(e.to_string());
                record.updated_at = Utc::now();
                self.db.save_message(&record, "FAILED", e.to_string())?;
                self.logs.error("SFTP", "nordgrid_sftp::client", Some(&message_id), format!("SFTP push failed: {}", e));
            }
        }

        Ok(record)
    }

    pub fn ingest_inbound_file(&self, conn: &PartnerConnection, filename: &str, payload: &[u8]) -> Result<()> {
        let env_id = Uuid::now_v7().to_string();
        let payload_sha = sha256_hex(payload);
        let dedup_key = format!("sftp:{}:{}:{}", conn.id, filename, payload_sha);
        let now = Utc::now();

        if let Some(existing_uuid) = self.db.claim_message_id(Protocol::Sftp, &dedup_key, &env_id)? {
            // Only treat as an already-ingested duplicate if the original message row is durably committed!
            // If an identical upload is concurrently in-flight (not yet committed), return an error so the
            // partner retries cleanly instead of receiving a premature SFTP OK.
            if self.db.get_message(&existing_uuid)?.is_none() {
                self.logs.warn(
                    "SFTP",
                    "nordgrid_sftp::server",
                    Some(&dedup_key),
                    format!(
                        "Concurrent in-flight SFTP upload '{}' from '{}' (claim={}); returning retryable SFTP error",
                        filename, conn.name, existing_uuid
                    ),
                );
                anyhow::bail!(
                    "SFTP upload '{}' already in progress (claim={}); retry later",
                    filename,
                    existing_uuid
                );
            }
            self.logs.warn(
                "SFTP",
                "nordgrid_sftp::server",
                Some(&dedup_key),
                format!(
                    "SFTP DUPLICATE upload '{}' from '{}' blocked (identical SHA-256 already ingested as {})",
                    filename, conn.name, existing_uuid
                ),
            );
            let mut headers = BTreeMap::new();
            headers.insert("SFTP-Partner".into(), conn.name.clone());
            headers.insert("SFTP-User".into(), conn.sftp_username.clone().unwrap_or_default());
            headers.insert("SFTP-Virtual-Path".into(), format!("/inbound/{}", filename));
            let dup_rec = MessageRecord {
                id: env_id.clone(),
                protocol: Protocol::Sftp,
                direction: Direction::Inbound,
                status: MessageStatus::Duplicate,
                connection_id: Some(conn.id.clone()),
                partner_name: conn.name.clone(),
                message_id: dedup_key,
                sender_id: conn.remote_id.clone(),
                receiver_id: conn.local_id.clone(),
                filename: filename.to_string(),
                content_type: "application/octet-stream".into(),
                payload_size: payload.len() as i64,
                payload_sha256: payload_sha,
                doc_format: "DUPLICATE".into(),
                doc_type: "REPLAY_BLOCKED".into(),
                doc_number: existing_uuid.chars().take(8).collect(),
                control_ref: existing_uuid.clone(),
                mic_computed: None,
                mic_received: None,
                cipher_used: Some("SSH-Transport-Encrypted".into()),
                digest_used: Some("SHA-256".into()),
                signed: false,
                encrypted: true,
                compressed: false,
                receipt_type: Some("SFTP-DEDUP".into()),
                receipt_status: Some("DUPLICATE_IGNORED".into()),
                vault_dir: None,
                error_message: Some(format!("Identical SFTP file already ingested (original={})", existing_uuid)),
                headers,
                metadata: serde_json::json!({ "original_envelope_id": existing_uuid }),
                created_at: now,
                updated_at: now,
            };
            let _ = self.db.save_message(&dup_rec, "DUPLICATE_BLOCKED", format!("Duplicate SFTP file blocked (original={})", existing_uuid));
            return Ok(());
        }

        let message_id = format!("sftp-in-{}-{}", &payload_sha[..12], &env_id[..8]);
        let parsed = summarize(payload, "application/octet-stream");
        let receipt = format!(
            "SFTP-SERVER-INGEST\nPartner: {}\nFilename: {}\nBytes: {}\nSHA256: {}\nTimestamp: {}\n",
            conn.name, filename, payload.len(), payload_sha, now.to_rfc3339()
        );

        let (vault_dir, _) = match self.vault.store_capsule(
            &env_id,
            "SFTP",
            "INBOUND",
            &message_id,
            Some(payload),
            payload,
            Some(receipt.as_bytes()),
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = self.db.release_message_id(Protocol::Sftp, &dedup_key, &env_id);
                return Err(e);
            }
        };

        let mut headers = BTreeMap::new();
        headers.insert("SFTP-Partner".into(), conn.name.clone());
        headers.insert("SFTP-User".into(), conn.sftp_username.clone().unwrap_or_default());
        headers.insert("SFTP-Virtual-Path".into(), format!("/inbound/{}", filename));

        let contrl = if parsed.doc_format == "EDIFACT" && parsed.doc_type != "CONTRL" {
            Some(generate_edifact_contrl(&parsed))
        } else {
            None
        };

        let record = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::Sftp,
            direction: Direction::Inbound,
            status: MessageStatus::Received,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: message_id.clone(),
            sender_id: conn.remote_id.clone(),
            receiver_id: conn.local_id.clone(),
            filename: filename.to_string(),
            content_type: match parsed.doc_format.as_str() {
                "EDIFACT" => "application/EDIFACT".into(),
                "X12" => "application/EDI-X12".into(),
                "UBL / PEPPOL" | "FINVOICE" | "XML" => "application/xml".into(),
                "JSON" => "application/json".into(),
                _ => "application/octet-stream".into(),
            },
            payload_size: payload.len() as i64,
            payload_sha256: sha256_hex(payload),
            doc_format: parsed.doc_format.clone(),
            doc_type: parsed.doc_type.clone(),
            doc_number: parsed.doc_number.clone(),
            control_ref: parsed.control_ref.clone(),
            mic_computed: None,
            mic_received: None,
            cipher_used: Some("SSH-Transport-Encrypted".into()),
            digest_used: Some("SHA-256".into()),
            signed: false,
            encrypted: true,
            compressed: false,
            receipt_type: Some("SFTP-INGEST".into()),
            receipt_status: Some("STORED".into()),
            vault_dir: Some(vault_dir),
            error_message: None,
            headers,
            metadata: serde_json::json!({
                "summary_fields": parsed.summary_fields,
                "line_count": parsed.line_count,
                "auto_contrl_ready": contrl.is_some(),
                "auto_contrl": contrl,
            }),
            created_at: now,
            updated_at: now,
        };

        let ev_detail = format!("SFTP inbound file '{}' committed ({} bytes)", filename, payload.len());
        if let Err(e) = self.db.commit_inbound_atomically(
            &record,
            &[],
            &[("RECEIVED", ev_detail.as_str())],
            self.transactional_corner4,
        ) {
            let _ = self.db.release_message_id(Protocol::Sftp, &dedup_key, &env_id);
            return Err(e);
        }
        self.logs.info(
            "SFTP",
            "nordgrid_sftp::server",
            Some(&message_id),
            format!("SFTP RECEIVED '{}' from '{}' ({} {} #{})", filename, conn.name, parsed.doc_format, parsed.doc_type, parsed.doc_number),
        );
        if let Some(ref hook) = self.inbound_hook {
            hook(record, payload.to_vec());
        }
        Ok(())
    }
}

fn address(conn: &PartnerConnection) -> Result<(&str, u16)> {
    let host = conn
        .sftp_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("SFTP connection '{}' is missing sftp_host", conn.name))?;
    Ok((host, conn.sftp_port.unwrap_or(2222)))
}

/// Whether the partner closed the connection before it could ask for a login.
fn closed_before_login(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<russh::Error>() {
        Some(russh::Error::Disconnect) => true,
        Some(russh::Error::IO(e)) => closed_by_partner(e),
        _ => false,
    }
}

/// Resets the partner's connection when a push fails. Without it a partner that stopped reading keeps the
/// SSH session open for ever. A normal close is not enough: it waits behind the data the partner does not read.
struct HangUp(Option<TcpStream>);
impl Drop for HangUp {
    fn drop(&mut self) {
        if let Some(socket) = self.0.take() {
            let _ = socket.set_zero_linger();
            // Wakes the SSH session, which then closes the last handle of the socket
            let _ = socket.into_std().and_then(|s| s.shutdown(std::net::Shutdown::Both));
        }
    }
}

/// The SFTP channel of one push.
struct PushStream<S> {
    inner: S,
    /// Updated on every reply from the partner, `false` when the connection is gone. Only replies count as
    /// progress: bytes we have written can sit in buffers on the way for a long time.
    connected: watch::Sender<bool>,
    /// Closed when the push is over. Writes then fail, because the SFTP client's writer task would otherwise
    /// wait for ever for the partner to accept more, also after the connection is gone.
    push: oneshot::Sender<()>,
}

impl<S: AsyncRead + Unpin> AsyncRead for PushStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        self.connected.send_replace(buf.filled().len() > before);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PushStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        if self.push.poll_closed(cx).is_ready() {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct SftpClientHandler {
    expected_server_key: Option<PublicKey>,
    logs: LogHub,
    host_label: String,
    /// Set when the partner ends the session with "too many connections".
    partner_full: Arc<AtomicBool>,
}
impl russh::client::Handler for SftpClientHandler {
    type Error = anyhow::Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        // Only plain keys are pinned. We never offer to accept a host certificate.
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else { return Ok(false) };
        if let Some(ref expected) = self.expected_server_key {
            Ok(expected.key_data() == key.key_data())
        } else {
            if let Ok(openssh) = key.to_openssh() {
                self.logs.info(
                    "SFTP",
                    "nordgrid_sftp::hostkey",
                    None,
                    format!(
                        "Observed unpinned SFTP server host key for {} (pin via sftp_host_key_alias): {}",
                        self.host_label, openssh
                    ),
                );
            }
            Ok(true)
        }
    }

    async fn disconnected(&mut self, reason: DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                if matches!(info.reason_code, russh::Disconnect::TooManyConnections) {
                    self.partner_full.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
            DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// What a session is doing, so that a shutdown can end idle sessions at once and let the others finish.
struct SessionActivity {
    /// Open files and directories, running uploads and renames, and uploads still waiting for their rename.
    work: watch::Sender<usize>,
    last_request: StdMutex<Instant>,
    opened_file: AtomicBool,
}

impl SessionActivity {
    fn new() -> Self {
        Self { work: watch::Sender::new(0), last_request: StdMutex::new(Instant::now()), opened_file: AtomicBool::new(false) }
    }

    fn touch(&self) {
        *self.last_request.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// Counts as work until the returned guard is dropped.
    fn begin(self: &Arc<Self>) -> WorkGuard {
        self.work.send_modify(|n| *n += 1);
        WorkGuard(self.clone())
    }

    async fn no_work(&self) {
        let _ = self.work.subscribe().wait_for(|n| *n == 0).await;
    }

    /// Returns when the session has no work and its client has been silent long enough.
    async fn quiet(&self) {
        loop {
            self.no_work().await;
            let silent = self.last_request.lock().unwrap_or_else(|e| e.into_inner()).elapsed();
            let enough =
                if self.opened_file.load(Ordering::Relaxed) { SHUTDOWN_QUIET_AFTER_FILE } else { SHUTDOWN_QUIET };
            if silent >= enough {
                return;
            }
            tokio::time::sleep(enough - silent).await;
        }
    }
}

struct WorkGuard(Arc<SessionActivity>);

impl Drop for WorkGuard {
    fn drop(&mut self) {
        self.0.touch();
        self.0.work.send_modify(|n| *n -= 1);
    }
}

struct SshSessionHandler {
    activity: Arc<SessionActivity>,
    engine: Arc<SftpEngine>,
    peer: Option<SocketAddr>,
    partner: Option<PartnerConnection>,
    /// Whether a key was refused on this connection.
    key_refused: bool,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl SshSessionHandler {
    /// Live pre-auth IP/CIDR allowlist check (Layer 1: gateway-wide allowlist, Layer 2: per-partner allowlist).
    fn check_ip_allowed(&self, user: &str, conn: &PartnerConnection) -> Result<(), String> {
        let global_ips = self.engine.db.get_sftp_global_allowed_ips().map_err(|e| format!("SFTP IP_BLOCKED for '{user}': cannot read the IP allowlist: {e:#}"))?;
        let partner_ips = &conn.sftp_allowed_ips;
        if global_ips.is_empty() && partner_ips.is_empty() {
            return Ok(());
        }
        let Some(peer_addr) = self.peer else {
            return Err(format!("SFTP IP_BLOCKED for '{}': missing peer IP while IP allowlist is active", user));
        };
        let peer_ip = peer_addr.ip();
        if !global_ips.is_empty() && !ip_matches_allowlist(peer_ip, &global_ips) {
            return Err(format!(
                "SFTP IP_BLOCKED: peer {} rejected by gateway-wide SFTP IP allowlist {:?} (user='{}')",
                peer_ip, global_ips, user
            ));
        }
        if !partner_ips.is_empty() && !ip_matches_allowlist(peer_ip, partner_ips) {
            return Err(format!(
                "SFTP IP_BLOCKED: peer {} rejected by partner '{}' SFTP IP allowlist {:?} (user='{}')",
                peer_ip, conn.name, partner_ips, user
            ));
        }
        Ok(())
    }

    /// SSH clients offer all their keys, one after the other, until one fits. So all refused keys of a connection
    /// count as one failure. Every wrong password still counts.
    fn note_refused_key(&mut self, reason: &str) {
        if !self.key_refused {
            self.key_refused = true;
            self.note_failure(reason);
        }
    }

    /// Called once the client has proved that it holds the key.
    fn check_public_key(&mut self, user: &str, pubkey: &PublicKey) -> Auth {
        self.activity.touch();
        if let Ok(Some(conn)) = self.engine.db.find_sftp_connection_by_user(user) {
            if let Err(reason) = self.check_ip_allowed(user, &conn) {
                self.engine.logs.warn("SFTP", "nordgrid_sftp::ip_filter", None, &reason);
                self.note_refused_key(&reason);
                return Auth::Reject { proceed_with_methods: None, partial_success: false };
            }
            if let Some(ref allowed) = conn.sftp_public_key {
                if let Ok(expected) = PublicKey::from_openssh(allowed.trim()) {
                    if expected.key_data() == pubkey.key_data() {
                        if let Some(peer) = self.peer {
                            self.engine.shield.record_auth_success(peer.ip());
                        }
                        self.engine.logs.info("SFTP", "nordgrid_sftp::auth", None, format!("SFTP pubkey auth accepted for '{}' from {:?}", user, self.peer));
                        self.partner = Some(conn);
                        return Auth::Accept;
                    }
                }
            }
        }
        self.engine.logs.warn("SFTP", "nordgrid_sftp::auth", None, format!("SFTP pubkey auth rejected for '{}' from {:?}", user, self.peer));
        self.note_refused_key(&format!("invalid ssh key for '{}'", user));
        Auth::Reject { proceed_with_methods: None, partial_success: false }
    }

    fn note_failure(&self, reason: &str) {
        if let Some(peer) = self.peer {
            if let Some(ban) = self.engine.shield.record_auth_failure(peer.ip(), reason) {
                self.engine.logs.warn(
                    "SFTP",
                    "nordgrid_sftp::shield",
                    None,
                    format!(
                        "SFTP AUTO_BANNED peer {} for {}s after {} failed auth attempts (offense #{}; reason={})",
                        ban.ip, ban.remaining_secs, ban.failures, ban.offense_count, ban.reason
                    ),
                );
                if let Some(ref hook) = self.engine.ban_hook {
                    hook(ban);
                }
            }
        }
    }
}

impl russh::server::Handler for SshSessionHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.activity.touch();
        if let Ok(Some(conn)) = self.engine.db.find_sftp_connection_by_user(user) {
            if let Err(reason) = self.check_ip_allowed(user, &conn) {
                self.engine.logs.warn("SFTP", "nordgrid_sftp::ip_filter", None, &reason);
                self.note_failure(&reason);
                return Ok(Auth::Reject { proceed_with_methods: None, partial_success: false });
            }
            if conn.sftp_require_pubkey {
                let msg = format!(
                    "SFTP password auth disabled for '{}' (SSH Public Key ONLY enforced) from {:?}",
                    user, self.peer
                );
                self.engine.logs.warn("SFTP", "nordgrid_sftp::auth", None, &msg);
                self.note_failure("password auth disabled (pubkey-only)");
                return Ok(Auth::Reject { proceed_with_methods: None, partial_success: false });
            }
            if let Some(expected_pw) = conn.sftp_password.as_deref() {
                if !expected_pw.is_empty() && ct_eq_str(expected_pw, password) {
                    if let Some(peer) = self.peer {
                        self.engine.shield.record_auth_success(peer.ip());
                    }
                    self.engine.logs.info("SFTP", "nordgrid_sftp::auth", None, format!("SFTP password auth accepted for '{}' from {:?}", user, self.peer));
                    self.partner = Some(conn);
                    return Ok(Auth::Accept);
                }
            }
        }
        self.engine.logs.warn("SFTP", "nordgrid_sftp::auth", None, format!("SFTP password auth rejected for '{}' from {:?}", user, self.peer));
        self.note_failure(&format!("invalid password for '{}'", user));
        Ok(Auth::Reject { proceed_with_methods: None, partial_success: false })
    }

    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        Ok(self.check_public_key(user, key.public_key))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.activity.touch();
        self.channels.lock().await.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn data(&mut self, _channel: ChannelId, _data: &[u8], _session: &mut Session) -> Result<(), Self::Error> {
        self.activity.touch();
        Ok(())
    }

    async fn channel_eof(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            let Some(partner) = self.partner.clone() else {
                session.channel_failure(channel_id)?;
                return Ok(());
            };
            if let Some(channel) = self.channels.lock().await.remove(&channel_id) {
                let partner_root = self.engine.storage_root.join(sanitize_name(&partner.id));
                let _ = fs::create_dir_all(partner_root.join("inbound"));
                let _ = fs::create_dir_all(partner_root.join("outbound"));
                let handler = VirtualSftpSession {
                    activity: self.activity.clone(),
                    engine: self.engine.clone(),
                    partner,
                    partner_root,
                    open_files: HashMap::new(),
                    read_dirs: HashMap::new(),
                    staged: HashMap::new(),
                    next_handle: 1,
                };
                session.channel_success(channel_id)?;
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), handler).await;
                });
                return Ok(());
            }
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

struct OpenVirtualFile {
    vpath: String,
    disk_path: PathBuf,
    writable: bool,
    dirty: bool,
    failed: bool,
    buf: Vec<u8>,
    work: WorkGuard,
}

/// A folder being listed. The names are read once, when it is opened, so a listing left open by a client holds
/// no file descriptor and files that come or go meanwhile do not disturb the rest.
struct OpenFolder {
    path: PathBuf,
    names: std::vec::IntoIter<String>,
}

impl OpenFolder {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        let mut names = Vec::new();
        for ent in fs::read_dir(&path)? {
            if let Ok(name) = ent?.file_name().into_string() {
                names.push(name);
            }
        }
        Ok(Self { path, names: names.into_iter() })
    }

    /// The next files, skipping those removed since the folder was opened. Empty when all are sent.
    fn next_page(&mut self) -> Vec<File> {
        let mut files = Vec::new();
        let mut bytes = 0;
        while bytes < SFTP_LIST_PAGE_BYTES {
            let Some(name) = self.names.next() else { break };
            if let Ok(meta) = fs::symlink_metadata(self.path.join(&name)) {
                let file = File::new(name, meta_to_attrs(&meta));
                // Two length fields and the attributes take 40 bytes
                bytes += file.filename.len() + file.longname.len() + 40;
                files.push(file);
            }
        }
        files
    }
}

struct VirtualSftpSession {
    activity: Arc<SessionActivity>,
    engine: Arc<SftpEngine>,
    partner: PartnerConnection,
    partner_root: PathBuf,
    open_files: HashMap<String, OpenVirtualFile>,
    read_dirs: HashMap<String, (OpenFolder, WorkGuard)>,
    /// Files this session uploaded under a temporary name and has not renamed yet.
    staged: HashMap<PathBuf, WorkGuard>,
    next_handle: u64,
}

impl VirtualSftpSession {
    fn resolve_vpath(&self, vpath: &str) -> Result<(String, PathBuf), StatusCode> {
        let norm = vpath.trim().replace('\\', "/");
        let clean = norm.trim_start_matches('/').trim_end_matches('/');
        if clean.contains("..") {
            return Err(StatusCode::PermissionDenied);
        }
        if clean.is_empty() || clean == "." {
            return Ok(("/".into(), self.partner_root.clone()));
        }
        let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if parts.is_empty() {
            return Ok(("/".into(), self.partner_root.clone()));
        }
        if parts[0] != "inbound" && parts[0] != "outbound" {
            return Err(StatusCode::PermissionDenied);
        }
        let mut disk = self.partner_root.clone();
        for p in &parts {
            disk.push(sanitize_name(p));
        }
        Ok((format!("/{}", parts.join("/")), disk))
    }

    fn alloc_handle(&mut self) -> String {
        let h = format!("h{}", self.next_handle);
        self.next_handle += 1;
        h
    }
}

/// Our handles are plain text. Any other bytes simply match no open file.
fn handle_name(handle: &SftpHandle) -> String {
    String::from_utf8_lossy(handle.as_bytes()).into_owned()
}

impl russh_sftp::server::Handler for VirtualSftpSession {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _version: u32, _extensions: HashMap<String, String>) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let (norm, _) = self.resolve_vpath(&path).unwrap_or_else(|_| ("/".into(), self.partner_root.clone()));
        Ok(Name {
            id,
            files: vec![File::dummy(&norm)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let (_, disk) = self.resolve_vpath(&path)?;
        let meta = fs::metadata(&disk).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs { id, attrs: meta_to_attrs(&meta) })
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let handle = handle_name(&handle);
        let f = self.open_files.get(&handle).ok_or(StatusCode::NoSuchFile)?;
        let mut attrs = FileAttributes::dummy();
        attrs.size = Some(f.buf.len() as u64);
        Ok(Attrs { id, attrs })
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        if self.open_files.len() + self.read_dirs.len() >= MAX_SFTP_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }
        let (_, disk) = self.resolve_vpath(&path)?;
        if !disk.is_dir() {
            return Err(StatusCode::NoSuchFile);
        }
        let work = self.activity.begin();
        let folder = tokio::task::spawn_blocking(move || OpenFolder::open(disk))
            .await
            .map_err(|_| StatusCode::Failure)?
            .map_err(|_| StatusCode::Failure)?;
        let handle = self.alloc_handle();
        self.read_dirs.insert(handle.clone(), (folder, work));
        Ok(Handle { id, handle: handle.into() })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        let handle = handle_name(&handle);
        let (mut folder, work) = self.read_dirs.remove(&handle).ok_or(StatusCode::NoSuchFile)?;
        let (folder, files) = tokio::task::spawn_blocking(move || {
            let files = folder.next_page();
            (folder, files)
        })
        .await
        .map_err(|_| StatusCode::Failure)?;
        self.read_dirs.insert(handle, (folder, work));
        if files.is_empty() {
            return Err(StatusCode::Eof);
        }
        Ok(Name { id, files })
    }

    async fn open(&mut self, id: u32, filename: String, pflags: OpenFlags, _attrs: FileAttributes) -> Result<Handle, Self::Error> {
        if self.open_files.len() + self.read_dirs.len() >= MAX_SFTP_OPEN_HANDLES {
            return Err(StatusCode::Failure);
        }
        let work = self.activity.begin();
        let (norm, disk) = self.resolve_vpath(&filename)?;
        let writable = pflags.contains(OpenFlags::WRITE) || pflags.contains(OpenFlags::CREATE);
        // Only allow file targets inside /inbound/<file> (write) or /inbound/<file> & /outbound/<file> (read)
        let depth = norm.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).count();
        if depth < 2 || disk.is_dir() {
            return Err(StatusCode::PermissionDenied);
        }
        if writable && !norm.starts_with("/inbound/") {
            return Err(StatusCode::PermissionDenied);
        }
        let buf = if writable && pflags.contains(OpenFlags::TRUNCATE) {
            Vec::new()
        } else if disk.exists() {
            let meta = fs::metadata(&disk).map_err(|_| StatusCode::NoSuchFile)?;
            if meta.len() as usize > MAX_SFTP_FILE_BYTES {
                return Err(StatusCode::Failure);
            }
            off_workers(async { fs::read(&disk) }).await.map_err(|_| StatusCode::Failure)?
        } else if writable {
            Vec::new()
        } else {
            return Err(StatusCode::NoSuchFile);
        };
        let existing_bytes: usize = self.open_files.values().map(|f| f.buf.len()).sum();
        if existing_bytes.saturating_add(buf.len()) > MAX_SFTP_SESSION_BYTES {
            return Err(StatusCode::Failure);
        }
        self.activity.opened_file.store(true, Ordering::Relaxed);
        let handle = self.alloc_handle();
        let created_new = writable && (!disk.exists() || pflags.contains(OpenFlags::TRUNCATE));
        self.open_files.insert(
            handle.clone(),
            OpenVirtualFile {
                vpath: norm,
                disk_path: disk,
                writable,
                dirty: created_new,
                failed: false,
                buf,
                work,
            },
        );
        Ok(Handle { id, handle: handle.into() })
    }

    async fn read(&mut self, id: u32, handle: SftpHandle, offset: u64, len: u32) -> Result<Data, Self::Error> {
        let handle = handle_name(&handle);
        let f = self.open_files.get(&handle).ok_or(StatusCode::NoSuchFile)?;
        let Ok(off) = usize::try_from(offset) else {
            return Err(StatusCode::Eof);
        };
        if off >= f.buf.len() {
            return Err(StatusCode::Eof);
        }
        let end = off.saturating_add(len as usize).min(f.buf.len());
        Ok(Data { id, data: f.buf[off..end].to_vec() })
    }

    async fn write(&mut self, id: u32, handle: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, Self::Error> {
        let handle = handle_name(&handle);
        let total_session_bytes: usize = self.open_files.values().map(|f| f.buf.len()).sum();
        let f = self.open_files.get_mut(&handle).ok_or(StatusCode::NoSuchFile)?;
        if !f.writable {
            return Err(StatusCode::PermissionDenied);
        }
        if f.failed {
            return Err(StatusCode::Failure);
        }
        let off = match usize::try_from(offset) {
            Ok(v) => v,
            Err(_) => {
                f.failed = true;
                return Err(StatusCode::Failure);
            }
        };
        let end = match off.checked_add(data.len()) {
            Some(v) => v,
            None => {
                f.failed = true;
                return Err(StatusCode::Failure);
            }
        };
        let growth = end.saturating_sub(f.buf.len());
        if end > MAX_SFTP_FILE_BYTES || total_session_bytes.saturating_add(growth) > MAX_SFTP_SESSION_BYTES {
            f.failed = true;
            f.buf.clear();
            self.engine.logs.warn(
                "SFTP",
                "nordgrid_sftp::server",
                None,
                format!("SFTP upload rejected for '{}': size {} exceeds {} byte limit (handle invalidated)", self.partner.name, end, MAX_SFTP_FILE_BYTES),
            );
            return Err(StatusCode::Failure);
        }
        if end > f.buf.len() {
            f.buf.resize(end, 0);
        }
        f.buf[off..end].copy_from_slice(&data);
        f.dirty = true;
        Ok(ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        let handle = handle_name(&handle);
        if let Some(f) = self.open_files.remove(&handle) {
            if f.failed {
                // Discard failed/oversized in-memory upload buffer WITHOUT unlinking the shared disk path
                // (which may hold a previously committed valid file!).
                self.read_dirs.remove(&handle);
                return Err(StatusCode::Failure);
            }
            if f.writable && f.dirty {
                if let Some(parent) = f.disk_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if f.vpath.starts_with("/inbound/") && !is_staging_vpath(&f.vpath) {
                    let fname = f
                        .disk_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("upload.edi")
                        .to_string();
                    let lock = self.engine.ingest_lock(&self.partner.id, &fname);
                    let _guard = lock.lock().await;
                    let _turn = large_document(f.buf.len()).await;
                    off_workers(async {
                        // Ingest from our exact immutable in-memory buffer BEFORE exposing at shared disk path!
                        if let Err(e) = self.engine.ingest_inbound_file(&self.partner, &fname, &f.buf) {
                            self.engine.logs.error("SFTP", "nordgrid_sftp::server", None, format!("SFTP ingest failed for '{}': {}", fname, e));
                            return Err(StatusCode::Failure);
                        }
                        let tmp_disk = f.disk_path.with_file_name(format!(".close-{}.tmp", &Uuid::new_v4().simple().to_string()[..12]));
                        fs::write(&tmp_disk, &f.buf).map_err(|_| StatusCode::Failure)?;
                        if fs::rename(&tmp_disk, &f.disk_path).is_err() {
                            let _ = fs::remove_file(&tmp_disk);
                            return Err(StatusCode::Failure);
                        }
                        Ok(())
                    })
                    .await?;
                } else {
                    let tmp_disk = f.disk_path.with_file_name(format!(".stage-{}.tmp", &Uuid::new_v4().simple().to_string()[..12]));
                    off_workers(async { fs::write(&tmp_disk, &f.buf) }).await.map_err(|_| StatusCode::Failure)?;
                    if fs::rename(&tmp_disk, &f.disk_path).is_err() {
                        let _ = fs::remove_file(&tmp_disk);
                        return Err(StatusCode::Failure);
                    }
                    self.staged.insert(f.disk_path, f.work);
                }
            }
        }
        self.read_dirs.remove(&handle);
        Ok(ok_status(id))
    }

    async fn rename(&mut self, id: u32, oldpath: String, newpath: String) -> Result<Status, Self::Error> {
        let _work = self.activity.begin();
        let (old_vpath, old_disk) = self.resolve_vpath(&oldpath)?;
        let (new_vpath, new_disk) = self.resolve_vpath(&newpath)?;
        // Never allow renaming top-level chroot directories or crossing between /inbound and /outbound
        let old_parts: Vec<&str> = old_vpath.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        let new_parts: Vec<&str> = new_vpath.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        if old_parts.len() < 2 || new_parts.len() < 2 || old_parts[0] != new_parts[0] || old_parts[0] != "inbound" {
            return Err(StatusCode::PermissionDenied);
        }
        if new_vpath.starts_with("/inbound/") && !is_staging_vpath(&new_vpath) {
            let fname = new_disk
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("upload.edi")
                .to_string();
            // Serialize concurrent same-name renames AND isolate our source file under a unique private path
            // so no concurrent session can replace the payload between rename and ingest!
            let lock = self.engine.ingest_lock(&self.partner.id, &fname);
            let _guard = lock.lock().await;
            let _turn = large_document(fs::metadata(&old_disk).map_or(0, |m| m.len() as usize)).await;
            off_workers(async {
                let isolated = new_disk.with_file_name(format!(".ingesting-{}.bin", &Uuid::new_v4().simple().to_string()[..12]));
                fs::rename(&old_disk, &isolated).map_err(|_| StatusCode::Failure)?;
                let ingest_res: std::result::Result<(), StatusCode> = (|| {
                    let meta = fs::metadata(&isolated).map_err(|_| StatusCode::Failure)?;
                    if meta.len() as usize > MAX_SFTP_FILE_BYTES {
                        return Err(StatusCode::Failure);
                    }
                    let bytes = fs::read(&isolated).map_err(|_| StatusCode::Failure)?;
                    if let Err(e) = self.engine.ingest_inbound_file(&self.partner, &fname, &bytes) {
                        self.engine.logs.error("SFTP", "nordgrid_sftp::server", None, format!("SFTP rename ingest failed for '{}': {}", fname, e));
                        return Err(StatusCode::Failure);
                    }
                    fs::rename(&isolated, &new_disk).map_err(|_| StatusCode::Failure)?;
                    Ok(())
                })();
                if let Err(code) = ingest_res {
                    // Restore original staging file if ingest failed before commit (best-effort)
                    let _ = fs::rename(&isolated, &old_disk);
                    return Err(code);
                }
                Ok(())
            })
            .await?;
            self.staged.remove(&old_disk);
        } else {
            fs::rename(&old_disk, &new_disk).map_err(|_| StatusCode::Failure)?;
            if let Some(work) = self.staged.remove(&old_disk) {
                self.staged.insert(new_disk, work);
            }
        }
        Ok(ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        let (vpath, disk) = self.resolve_vpath(&filename)?;
        let depth = vpath.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).count();
        if depth < 2 || disk.is_dir() {
            return Err(StatusCode::PermissionDenied);
        }
        fs::remove_file(&disk).map_err(|_| StatusCode::NoSuchFile)?;
        self.staged.remove(&disk);
        Ok(ok_status(id))
    }
}

fn ok_status(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

fn meta_to_attrs(meta: &fs::Metadata) -> FileAttributes {
    let mut attrs = FileAttributes::dummy();
    attrs.size = Some(meta.len());
    attrs.permissions = Some(if meta.is_dir() { 0o040755 } else { 0o100644 });
    attrs
}

fn sanitize_name(s: &str) -> String {
    let raw: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let clean = raw.trim_start_matches('.');
    if clean.is_empty() || clean == "." || clean == ".." {
        "file.edi".into()
    } else {
        clean.to_string()
    }
}

#[allow(dead_code)]
fn _assert_path_is_cross_platform(_p: &Path) {}

/// A partner for tests that logs in with a password. New partners do not by default.
#[cfg(test)]
pub(crate) fn test_partner(name: String, protocol: Protocol) -> PartnerConnection {
    PartnerConnection { sftp_require_pubkey: false, ..PartnerConnection::new_default(name, protocol) }
}

#[cfg(test)]
mod burst_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// TCP_NODELAY on the gateway's end of a connection of which the test holds the other end. Both ends are
    /// open files of this process, so it is found by its addresses.
    #[cfg(unix)]
    fn gateway_nodelay(test_end: &tokio::net::TcpStream) -> bool {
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
    async fn every_connection_sends_small_packets_at_once() {
        use tokio::io::AsyncReadExt;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-nodelay-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Arc::new(SftpEngine::new(db.clone(), vault, logs, dir.join("sftp")).unwrap());

        // A partner connects to the gateway
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(engine.clone().start_server_bound(listener));
        let mut partner = tokio::net::TcpStream::connect(addr).await.unwrap();
        partner.read_exact(&mut [0; 4]).await.unwrap();
        assert!(gateway_nodelay(&partner), "accepted connection");
        server.abort();

        // The gateway connects to a partner
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = crate::test_partner("Nodelay SFTP".into(), Protocol::Sftp);
        conn.sftp_host = Some("127.0.0.1".into());
        conn.sftp_port = Some(listener.local_addr().unwrap().port());
        conn.sftp_username = Some("nodelay_user".into());
        conn.sftp_password = Some("s3cr3t-pass-2026".into());
        db.upsert_connection(&conn).unwrap();
        let send = tokio::spawn(async move { engine.send_message(&conn, "A.EDI", "text/plain", b"A").await });
        let accept = tokio::time::timeout(Duration::from_secs(10), listener.accept());
        let (mut partner, _) = accept.await.expect("the gateway connects").unwrap();
        partner.read_exact(&mut [0; 4]).await.unwrap();
        assert!(gateway_nodelay(&partner), "opened connection");
        drop(partner);
        let _ = send.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn brute_force_shield_bans_escalates_and_unbans() {
        let shield = BruteForceShield::new();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();

        for _ in 0..(SHIELD_MAX_FAILURES - 1) {
            assert!(shield.record_auth_failure(ip, "bad pass").is_none());
            assert!(shield.check_banned(ip).is_none());
        }
        let ban1 = shield.record_auth_failure(ip, "bad pass").expect("should trigger ban");
        assert_eq!(ban1.offense_count, 1);
        assert_eq!(ban1.remaining_secs, SHIELD_BASE_BAN_SECS);
        assert!(shield.check_banned(ip).is_some());

        // Second offense doubles ban duration
        for _ in 0..(SHIELD_MAX_FAILURES - 1) {
            shield.record_auth_failure(ip, "bad pass");
        }
        let ban2 = shield.record_auth_failure(ip, "bad pass").expect("second ban");
        assert_eq!(ban2.offense_count, 2);
        assert_eq!(ban2.remaining_secs, SHIELD_BASE_BAN_SECS * 2);

        assert!(shield.unban_ip("198.51.100.7"));
        assert!(shield.check_banned(ip).is_none());
    }

    #[tokio::test]
    async fn refused_keys_count_once_per_connection_and_wrong_passwords_every_time() {
        use russh::server::Handler;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-keys-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Arc::new(SftpEngine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), logs, dir.join("sftp")).unwrap());
        let key = || PrivateKey::random(&mut russh::keys::key::safe_rng(), russh::keys::Algorithm::Ed25519).unwrap().public_key().clone();
        let right = key();
        let mut conn = crate::test_partner("Many keys".into(), Protocol::Sftp);
        conn.sftp_username = Some("many_keys".into());
        conn.sftp_public_key = Some(right.to_openssh().unwrap());
        db.upsert_connection(&conn).unwrap();

        let peer: SocketAddr = "198.51.100.8:50000".parse().unwrap();
        let connect = || SshSessionHandler { activity: Arc::new(SessionActivity::new()), engine: engine.clone(), peer: Some(peer), partner: None, key_refused: false, channels: Default::default() };
        let banned = || engine.shield.check_banned(peer.ip()).is_some();

        // A client with many keys can log in as often as it wants.
        for _ in 0..SHIELD_MAX_FAILURES * 2 {
            let mut client = connect();
            for _ in 0..SHIELD_MAX_FAILURES + 1 {
                assert!(matches!(client.check_public_key("many_keys", &key()), Auth::Reject { .. }));
            }
            assert!(matches!(client.check_public_key("many_keys", &right), Auth::Accept));
            assert!(!banned());
        }
        // One that never has the right key is banned after as many connections as before after keys,
        // even when it offers several wrong keys per connection.
        for n in 1..=SHIELD_MAX_FAILURES {
            let mut client = connect();
            for _ in 0..SHIELD_MAX_FAILURES + 1 {
                assert!(matches!(client.check_public_key("many_keys", &key()), Auth::Reject { .. }));
            }
            assert_eq!(banned(), n == SHIELD_MAX_FAILURES);
        }
        // Refused keys and wrong passwords on the same connection share the failure budget.
        engine.shield.clear_all();
        let mut mixed = connect();
        for _ in 0..3 {
            assert!(matches!(mixed.check_public_key("many_keys", &key()), Auth::Reject { .. }));
        }
        assert!(!banned());
        for n in 1..SHIELD_MAX_FAILURES {
            assert!(matches!(mixed.auth_password("many_keys", "wrong").await.unwrap(), Auth::Reject { .. }));
            assert_eq!(banned(), n + 1 == SHIELD_MAX_FAILURES);
        }
        // Multiple keys from a disallowed IP also count once per connection.
        engine.shield.clear_all();
        conn.sftp_allowed_ips = vec!["203.0.113.1/32".into()];
        db.upsert_connection(&conn).unwrap();
        let mut blocked = connect();
        for _ in 0..SHIELD_MAX_FAILURES + 1 {
            assert!(matches!(blocked.check_public_key("many_keys", &right), Auth::Reject { .. }));
        }
        assert!(!banned());
        conn.sftp_allowed_ips.clear();
        db.upsert_connection(&conn).unwrap();

        engine.shield.clear_all();
        let mut guesser = connect();
        for n in 1..=SHIELD_MAX_FAILURES {
            guesser.auth_password("many_keys", "wrong").await.unwrap();
            assert_eq!(banned(), n == SHIELD_MAX_FAILURES);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn brute_force_shield_caps_concurrent_connections_per_ip() {
        let shield = BruteForceShield::new();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let mut guards = Vec::new();
        for _ in 0..SHIELD_MAX_CONCURRENT_PER_IP {
            guards.push(shield.try_acquire_slot(ip).expect("slot available"));
        }
        assert!(shield.try_acquire_slot(ip).is_none(), "should reject beyond concurrent cap");
        guards.pop();
        assert!(shield.try_acquire_slot(ip).is_some(), "slot freed after Drop");
    }

    #[test]
    fn virtual_sftp_chroot_blocks_traversal_and_other_dirs() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Arc::new(SftpEngine::new(db, vault, logs, dir.join("sftp")).unwrap());
        let conn = crate::test_partner("Test SFTP".into(), Protocol::Sftp);
        let session = VirtualSftpSession {
            activity: Arc::new(SessionActivity::new()),
            engine: engine.clone(),
            partner: conn.clone(),
            partner_root: dir.join("sftp").join("partner"),
            open_files: HashMap::new(),
            read_dirs: HashMap::new(),
            staged: HashMap::new(),
            next_handle: 1,
        };

        assert!(session.resolve_vpath("/inbound/order.edi").is_ok());
        assert!(session.resolve_vpath("/outbound/ack.edi").is_ok());
        assert!(session.resolve_vpath("/etc/passwd").is_err());
        assert!(session.resolve_vpath("/inbound/../../etc/passwd").is_err());
        assert!(session.resolve_vpath("..\\outbound\\..\\secret").is_err());

        // Deduplication blocks exact repeat upload without error
        engine.ingest_inbound_file(&conn, "PO_1.edi", b"UNA:+.? '\nUNB+A'\n").unwrap();
        engine.ingest_inbound_file(&conn, "PO_1.edi", b"UNA:+.? '\nUNB+A'\n").unwrap();
        let msgs = engine.db.list_messages(&Default::default()).unwrap();
        assert_eq!(msgs.iter().filter(|m| m.status == MessageStatus::Received).count(), 1);
        assert_eq!(msgs.iter().filter(|m| m.status == MessageStatus::Duplicate).count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_name_staging_ext_and_ct_eq_str() {
        assert_eq!(sanitize_name("../../evil/file name.edi"), "evilfilename.edi");
        assert_eq!(sanitize_name(".."), "file.edi");
        assert!(is_staging_vpath("/inbound/order.edi.tmp"));
        assert!(is_staging_vpath("/inbound/order.edi.filepart"));
        assert!(is_staging_vpath("/inbound/order.edi.PART"));
        assert!(is_staging_vpath("/inbound/order.edi.partial"));
        assert!(!is_staging_vpath("/inbound/order.edi"));
        assert!(ct_eq_str("secret123", "secret123"));
        assert!(!ct_eq_str("secret123", "secret124"));
        assert!(!ct_eq_str("short", "longer"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_same_name_outbound_sftp_sends_do_not_clobber_or_lose_files() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-concurrent-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Arc::new(
            SftpEngine::new(db.clone(), vault, logs, dir.join("sftp"))
                .unwrap()
                .with_strict_host_key(true),
        );

        // Pre-create SSH host key so both server and strict pinned client use it immediately
        let _ = engine.load_or_create_host_key().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut conn = crate::test_partner("Concurrent SFTP".into(), Protocol::Sftp);
        conn.sftp_host = Some("127.0.0.1".into());
        conn.sftp_port = Some(port);
        conn.sftp_username = Some("concurrent_user".into());
        conn.sftp_password = Some("s3cr3t-pass-2026".into());
        conn.sftp_inbound_dir = "/inbound".into();
        conn.sftp_host_key_alias = Some("nordgrid-sftp-host".into());
        db.upsert_connection(&conn).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let srv_engine = engine.clone();
        let srv_task = tokio::spawn(async move {
            let _ = srv_engine
                .start_server_bound_with_shutdown(listener, shutdown_rx)
                .await;
        });

        // Two waves of 6 concurrent sends (12 total) to the exact same filename "document.edi"
        // (stays within SHIELD_MAX_CONCURRENT_PER_IP = 8 while colliding within the same millisecond window)
        let mut expected_hashes = std::collections::BTreeSet::new();
        for wave in 0..2 {
            let mut tasks = tokio::task::JoinSet::new();
            for i in 0..6 {
                let eng = engine.clone();
                let c = conn.clone();
                let payload = format!("UNA:+.? '\nUNB+CONCURRENT+WAVE{}+DOC{}+{}'\n", wave, i, Uuid::new_v4())
                    .into_bytes();
                expected_hashes.insert(sha256_hex(&payload));
                tasks.spawn(async move {
                    eng.send_message(&c, "document.edi", "application/EDIFACT", &payload)
                        .await
                });
            }
            while let Some(res) = tasks.join_next().await {
                let rec = res.expect("task join").expect("sftp send_message");
                assert_eq!(
                    rec.status,
                    MessageStatus::Delivered,
                    "concurrent same-name SFTP send must succeed, got {:?} ({:?})",
                    rec.status,
                    rec.error_message
                );
            }
        }

        let all_msgs = db.list_messages(&Default::default()).unwrap();
        let received_hashes: std::collections::BTreeSet<String> = all_msgs
            .iter()
            .filter(|m| m.direction == Direction::Inbound && m.status == MessageStatus::Received)
            .map(|m| m.payload_sha256.clone())
            .collect();
        assert_eq!(
            received_hashes, expected_hashes,
            "every one of the 12 concurrent same-name sends must be received intact with zero clobbering"
        );

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), srv_task).await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rsa_keys_work_for_the_server_and_for_logging_in() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-rsa-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let engine = Arc::new(SftpEngine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), logs, dir.join("sftp")).unwrap());

        let rsa_key = |alias: &str, kind: &str| {
            let key = PrivateKey::random(&mut russh::keys::key::safe_rng(), russh::keys::Algorithm::Rsa { hash: None }).unwrap();
            let mut rec = nordgrid_crypto::certs::generate_ssh_ed25519(alias, kind, alias).unwrap();
            rec.pem_key = Some(key.to_openssh(russh::keys::ssh_key::LineEnding::LF).unwrap().to_string());
            rec.pem_cert = key.public_key().to_openssh().unwrap();
            db.upsert_certificate(&rec).unwrap();
            rec.pem_cert
        };
        rsa_key("nordgrid-sftp-host", "ssh_host");
        let login_key = rsa_key("rsa-login", "ssh_client");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = crate::test_partner("RSA partner".into(), Protocol::Sftp);
        conn.sftp_host = Some("127.0.0.1".into());
        conn.sftp_port = Some(listener.local_addr().unwrap().port());
        conn.sftp_username = Some("rsa_user".into());
        conn.sftp_public_key = Some(login_key);
        conn.local_cert_alias = Some("rsa-login".into());
        conn.sftp_host_key_alias = Some("nordgrid-sftp-host".into());
        conn.sftp_inbound_dir = "/inbound".into();
        db.upsert_connection(&conn).unwrap();
        let srv = tokio::spawn(engine.clone().start_server_bound(listener));

        let rec = engine.send_message(&conn, "rsa.edi", "application/EDIFACT", b"UNB+RSA'").await.unwrap();
        assert_eq!(rec.status, MessageStatus::Delivered, "{:?}", rec.error_message);

        // Wrong RSA host-key pin is rejected.
        let mut wrong_host = conn.clone();
        wrong_host.sftp_host_key_alias = Some("rsa-login".into());
        let rec = engine.send_message(&wrong_host, "rsa-bad-host.edi", "application/EDIFACT", b"UNB+RSA'").await.unwrap();
        assert_eq!(rec.status, MessageStatus::Failed);

        // Wrong RSA login key is rejected.
        let mut wrong_login = conn.clone();
        wrong_login.local_cert_alias = Some("nordgrid-sftp-host".into());
        let rec = engine.send_message(&wrong_login, "rsa-bad-login.edi", "application/EDIFACT", b"UNB+RSA'").await.unwrap();
        assert_eq!(rec.status, MessageStatus::Failed);
        assert!(rec.error_message.as_deref().unwrap_or("").contains("authentication rejected"), "{:?}", rec.error_message);

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A session of a partner whose /outbound holds `names`, and the folder to delete after the test.
    fn session_with_outbound_files(names: &[String]) -> (VirtualSftpSession, PathBuf) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-list-{}", Uuid::new_v4().simple()));
        let conn = crate::test_partner("Listing SFTP".into(), Protocol::Sftp);
        let partner_root = dir.join("sftp").join(&conn.id);
        std::fs::create_dir_all(partner_root.join("outbound")).unwrap();
        for name in names {
            std::fs::write(partner_root.join("outbound").join(name), b"x").unwrap();
        }
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let session = VirtualSftpSession {
            engine: Arc::new(SftpEngine::new(db, vault, logs, dir.join("sftp")).unwrap()),
            activity: Arc::new(SessionActivity::new()),
            staged: HashMap::new(),
            partner: conn,
            partner_root,
            open_files: HashMap::new(),
            read_dirs: HashMap::new(),
            next_handle: 1,
        };
        (session, dir)
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    #[tokio::test]
    async fn large_folder_is_listed_in_messages_every_client_accepts() {
        use russh_sftp::server::Handler;

        // Short names, and names of 254 bytes that are not ASCII
        let names: Vec<String> = (0..6000)
            .map(|i| if i % 2 == 0 { format!("{i:05}.edi") } else { format!("{i:05}-{}", "å".repeat(124)) })
            .collect();
        let (mut session, dir) = session_with_outbound_files(&names);

        let handle = session.opendir(1, "/outbound".into()).await.unwrap().handle;
        let mut listed = Vec::new();
        let mut pages = 0;
        loop {
            let page = match session.readdir(2, handle.clone()).await {
                Ok(page) => page,
                Err(code) => {
                    assert_eq!(code, StatusCode::Eof);
                    break;
                }
            };
            listed.extend(page.files.iter().map(|f| f.filename.clone()));
            let bytes = russh_sftp::ser::to_bytes(&page).unwrap().len();
            assert!(bytes <= SFTP_LIST_PAGE_BYTES + 1024, "page of {bytes} bytes");
            pages += 1;
        }
        assert!(pages > 1);
        assert_eq!(sorted(listed), sorted(names));
        assert_eq!(session.readdir(3, handle.clone()).await.unwrap_err(), StatusCode::Eof);
        session.close(4, handle.clone()).await.unwrap();
        assert_eq!(session.readdir(5, handle).await.unwrap_err(), StatusCode::NoSuchFile);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn files_added_or_removed_during_a_listing_do_not_disturb_the_others() {
        use russh_sftp::server::Handler;

        let names: Vec<String> = (0..3000).map(|i| format!("ORDERS_20261226_{i:05}.edi")).collect();
        let (mut session, dir) = session_with_outbound_files(&names);
        let outbound = session.partner_root.join("outbound");

        let handle = session.opendir(1, "/outbound".into()).await.unwrap().handle;
        let mut listed: Vec<String> = Vec::new();
        let mut removed_unsent = None;
        while let Ok(page) = session.readdir(2, handle.clone()).await {
            // A partner that removes each file as soon as it is listed
            for f in &page.files {
                std::fs::remove_file(outbound.join(&f.filename)).unwrap();
            }
            listed.extend(page.files.into_iter().map(|f| f.filename));
            if removed_unsent.is_none() {
                let unsent = names.iter().find(|n| !listed.contains(n)).unwrap().clone();
                std::fs::remove_file(outbound.join(&unsent)).unwrap();
                removed_unsent = Some(unsent);
                std::fs::write(outbound.join("NEW.edi"), b"x").unwrap();
            }
        }
        let expected = names.into_iter().filter(|n| Some(n) != removed_unsent.as_ref()).collect();
        assert_eq!(sorted(listed), sorted(expected));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn empty_folder_and_the_limit_on_open_handles() {
        use russh_sftp::server::Handler;

        let (mut session, dir) = session_with_outbound_files(&[]);
        let mut handles = Vec::new();
        for id in 0..MAX_SFTP_OPEN_HANDLES as u32 {
            handles.push(session.opendir(id, "/outbound".into()).await.unwrap().handle);
        }
        assert_eq!(session.readdir(100, handles[0].clone()).await.unwrap_err(), StatusCode::Eof);
        assert_eq!(session.opendir(101, "/outbound".into()).await.unwrap_err(), StatusCode::Failure);
        session.close(102, handles.remove(0)).await.unwrap();
        assert!(session.opendir(103, "/outbound".into()).await.is_ok());
        session.close(104, handles.remove(0)).await.unwrap();
        assert_eq!(session.opendir(105, "/outbound/missing".into()).await.unwrap_err(), StatusCode::NoSuchFile);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let outbound = session.partner_root.join("outbound");
            fs::set_permissions(&outbound, fs::Permissions::from_mode(0o000)).unwrap();
            let unreadable = fs::read_dir(&outbound).is_err();
            if unreadable {
                assert_eq!(session.opendir(106, "/outbound".into()).await.unwrap_err(), StatusCode::Failure);
            }
            fs::set_permissions(&outbound, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rejects any server SFTP packet above OpenSSH's 256 KiB limit, just as OpenSSH's client disconnects.
    struct PacketCap<S> {
        inner: S,
        max_packet: usize,
        hdr: [u8; 4],
        hdr_len: usize,
        remaining: usize,
    }

    impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PacketCap<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PacketCap<S> {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let n = match std::pin::Pin::new(&mut this.inner).poll_write(cx, buf) {
                std::task::Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            let mut pos = 0;
            while pos < n {
                if this.remaining > 0 {
                    let take = this.remaining.min(n - pos);
                    this.remaining -= take;
                    pos += take;
                } else {
                    let need = 4 - this.hdr_len;
                    let take = need.min(n - pos);
                    this.hdr[this.hdr_len..this.hdr_len + take].copy_from_slice(&buf[pos..pos + take]);
                    this.hdr_len += take;
                    pos += take;
                    if this.hdr_len == 4 {
                        let len = u32::from_be_bytes(this.hdr) as usize;
                        this.hdr_len = 0;
                        if len > this.max_packet {
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("SFTP packet of {len} bytes exceeds {} byte client limit", this.max_packet),
                            )));
                        }
                        this.remaining = len;
                    }
                }
            }
            std::task::Poll::Ready(Ok(n))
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

    #[tokio::test]
    async fn sftp_client_reads_a_large_folder() {
        let names: Vec<String> = (0..5000).map(|i| format!("ORDERS_20261226_{i:05}.edi")).collect();
        let (session, dir) = session_with_outbound_files(&names);
        let _ = fs::create_dir_all(session.partner_root.join("inbound"));
        let (client, server) = tokio::io::duplex(64 * 1024);
        let capped = PacketCap { inner: server, max_packet: 256 * 1024, hdr: [0; 4], hdr_len: 0, remaining: 0 };
        russh_sftp::server::run(capped, session).await;

        let sftp = ClientSftpSession::new(client).await.unwrap();
        let listed = sftp.read_dir("/outbound").await.unwrap().map(|f| f.file_name()).collect();
        assert_eq!(sorted(listed), names);
        assert_eq!(sftp.read_dir("/inbound").await.unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct TestServer {
        dir: PathBuf,
        engine: Arc<SftpEngine>,
        port: u16,
        stop: watch::Sender<bool>,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    async fn start_test_server() -> TestServer {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-shutdown-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let mut conn = crate::test_partner("Shutdown SFTP".into(), Protocol::Sftp);
        conn.sftp_username = Some("partner".into());
        conn.sftp_password = Some("s3cr3t-pass-2026".into());
        db.upsert_connection(&conn).unwrap();
        let engine = Arc::new(SftpEngine::new(db, vault, logs, dir.join("sftp")).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(engine.clone().start_server_bound_with_shutdown(listener, stop_rx));
        TestServer { dir, engine, port, stop, task }
    }

    impl TestServer {
        async fn login(&self) -> (russh::client::Handle<SftpClientHandler>, ClientSftpSession) {
            let handler = SftpClientHandler {
                expected_server_key: None,
                logs: self.engine.logs.clone(),
                host_label: "test".into(),
                partner_full: Arc::default(),
            };
            let mut ssh = russh::client::connect(Default::default(), ("127.0.0.1", self.port), handler)
                .await
                .unwrap();
            assert!(ssh.authenticate_password("partner", "s3cr3t-pass-2026").await.unwrap().success());
            let channel = ssh.channel_open_session().await.unwrap();
            channel.request_subsystem(true, "sftp").await.unwrap();
            let sftp = ClientSftpSession::new(channel.into_stream()).await.unwrap();
            (ssh, sftp)
        }

        /// Signals shutdown and returns how long the server took to finish its sessions.
        async fn stopped_in(self) -> Duration {
            let begun = Instant::now();
            let _ = self.stop.send(true);
            self.finished().await;
            begun.elapsed()
        }

        async fn finished(self) {
            self.task.await.unwrap().unwrap();
            let _ = std::fs::remove_dir_all(&self.dir);
        }

        fn received(&self) -> Vec<String> {
            self.engine
                .db
                .list_messages(&Default::default())
                .unwrap()
                .into_iter()
                .filter(|m| m.status == MessageStatus::Received)
                .map(|m| m.filename)
                .collect()
        }
    }

    #[tokio::test]
    async fn shutdown_ends_idle_sessions_at_once() {
        let srv = start_test_server().await;
        let _tcp_only = tokio::net::TcpStream::connect(("127.0.0.1", srv.port)).await.unwrap();
        let (ssh, sftp) = srv.login().await;
        sftp.read_dir("/inbound").await.unwrap();
        tokio::time::sleep(SHUTDOWN_QUIET).await;

        let took = srv.stopped_in().await;
        assert!(took < Duration::from_millis(900), "idle sessions held the shutdown for {took:?}");
        assert!(ssh.is_closed(), "the client must see the session end");
    }

    #[tokio::test]
    async fn finished_transfers_only_hold_a_shutdown_until_the_client_has_been_silent() {
        let activity = Arc::new(SessionActivity::new());
        let silent_since = |ago: Duration| *activity.last_request.lock().unwrap() = Instant::now() - ago;
        let quiet = || tokio::time::timeout(Duration::from_millis(50), activity.quiet());
        silent_since(SHUTDOWN_QUIET);
        assert!(quiet().await.is_ok());
        activity.opened_file.store(true, Ordering::Relaxed);
        assert!(quiet().await.is_err());
        silent_since(SHUTDOWN_QUIET_AFTER_FILE);
        assert!(quiet().await.is_ok());
        let work = activity.begin();
        assert!(quiet().await.is_err());
        drop(work);
        silent_since(SHUTDOWN_QUIET_AFTER_FILE);
        assert!(quiet().await.is_ok());
    }

    #[tokio::test]
    async fn shutdown_waits_for_an_upload_and_its_late_rename() {
        let srv = start_test_server().await;
        let (ssh, sftp) = srv.login().await;
        let mut f = sftp.create("/inbound/order.edi.tmp").await.unwrap();
        f.write_all(b"UNA:+.? '\n").await.unwrap();
        let _ = srv.stop.send(true);

        // Both pauses are longer than the silence that ends an idle session
        let pause = SHUTDOWN_QUIET + Duration::from_millis(700);
        tokio::time::sleep(pause).await;
        f.write_all(b"UNB+LATE'\n").await.unwrap();
        f.shutdown().await.unwrap();
        tokio::time::sleep(pause).await;
        sftp.rename("/inbound/order.edi.tmp", "/inbound/order.edi").await.unwrap();

        assert_eq!(srv.received(), ["order.edi"]);
        ssh.disconnect(Disconnect::ByApplication, "", "").await.unwrap();
        let took = srv.stopped_in().await;
        assert!(took < Duration::from_millis(900), "ended {took:?} after the client left");
    }

    #[tokio::test]
    async fn shutdown_waits_for_a_download_and_its_late_delete() {
        let srv = start_test_server().await;
        let conn = srv.engine.db.find_sftp_connection_by_user("partner").unwrap().unwrap();
        stage_outbound_file_in_root(&srv.engine.storage_root, &conn.id, "ack.edi", b"UNB+ACK'").unwrap();
        let (ssh, sftp) = srv.login().await;
        let mut f = sftp.open("/outbound/ack.edi").await.unwrap();
        let _ = srv.stop.send(true);
        tokio::time::sleep(SHUTDOWN_QUIET + Duration::from_millis(700)).await;
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut f, &mut got).await.unwrap();
        assert_eq!(got, b"UNB+ACK'");
        f.shutdown().await.unwrap();
        tokio::time::sleep(SHUTDOWN_QUIET + Duration::from_millis(700)).await;
        sftp.remove_file("/outbound/ack.edi").await.unwrap();
        ssh.disconnect(Disconnect::ByApplication, "", "").await.unwrap();
        srv.finished().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_waits_for_storing_after_the_client_hangs_up() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-sftp-hangup-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let mut conn = crate::test_partner("Hangup SFTP".into(), Protocol::Sftp);
        conn.sftp_username = Some("partner".into());
        conn.sftp_password = Some("s3cr3t-pass-2026".into());
        db.upsert_connection(&conn).unwrap();

        let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel();
        let stored = Arc::new(AtomicBool::new(false));
        let stored_hook = stored.clone();
        let engine = Arc::new(
            SftpEngine::new(db, vault, logs, dir.join("sftp"))
                .unwrap()
                .with_inbound_hook(Arc::new(move |_rec, _bytes| {
                    let _ = entered_tx.send(());
                    std::thread::sleep(Duration::from_millis(400));
                    stored_hook.store(true, Ordering::SeqCst);
                })),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(engine.clone().start_server_bound_with_shutdown(listener, stop_rx));
        let srv = TestServer { dir, engine, port, stop, task };

        let (ssh, sftp) = srv.login().await;
        let mut f = sftp.create("/inbound/hangup.edi").await.unwrap();
        f.write_all(b"UNB+HANGUP'\n").await.unwrap();
        let close_task = tokio::spawn(async move {
            let _ = f.shutdown().await;
        });
        tokio::time::timeout(Duration::from_secs(5), entered_rx.recv()).await.unwrap().unwrap();
        // Client disconnects while the server is still storing the closed file.
        drop(sftp);
        drop(ssh);
        close_task.abort();
        let _ = srv.stop.send(true);
        srv.finished().await;
        assert!(stored.load(Ordering::SeqCst), "shutdown returned before storing finished");
    }

    /// How the test proxy between the gateway and the partner behaves.
    #[derive(Clone, Copy)]
    struct Line {
        bytes_per_sec: usize,
        /// Stop reading from the gateway after this many bytes.
        stop_after: usize,
        /// Drop both connections after this many bytes.
        drop_after: usize,
    }

    struct Rig {
        dir: PathBuf,
        engine: SftpEngine,
        conn: PartnerConnection,
        /// Runs only the pushes, so every task in it belongs to the gateway.
        gateway: Option<tokio::runtime::Runtime>,
        /// Becomes true when the partner has seen that the gateway closed the connection.
        hung_up: watch::Receiver<bool>,
    }

    impl Rig {
        /// A partner (our own SFTP server) behind a slow line, and an engine that pushes to it.
        async fn new(line: Line, limits: PushLimits) -> Self {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target")
                .join(format!("test-sftp-push-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            let engine = |name: &str| {
                let d = dir.join(name);
                let db = Database::open(&d.join("nordgrid.sqlite")).unwrap();
                SftpEngine::new(db, WormVault::new(d.join("vault")).unwrap(), LogHub::new(d.join("logs")).unwrap(), d.join("sftp")).unwrap()
            };
            std::fs::create_dir_all(dir.join("partner")).unwrap();
            std::fs::create_dir_all(dir.join("gateway")).unwrap();
            let partner = Arc::new(engine("partner"));
            let mut sender = engine("gateway");
            sender.push_limits = limits;

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            tokio::spawn(partner.clone().start_server_bound(listener));

            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut conn = crate::test_partner("Slow partner".into(), Protocol::Sftp);
            conn.sftp_host = Some("127.0.0.1".into());
            conn.sftp_port = Some(proxy.local_addr().unwrap().port());
            conn.sftp_username = Some("slow_user".into());
            conn.sftp_password = Some("s3cr3t-pass-2026".into());
            conn.sftp_inbound_dir = "/inbound".into();
            partner.db.upsert_connection(&conn).unwrap();

            let (hung_up_tx, hung_up) = watch::channel(false);
            tokio::spawn(async move {
                let (gateway, _) = proxy.accept().await.unwrap();
                let (mut from_gateway, mut to_gateway) = gateway.into_split();
                let (mut from_partner, mut to_partner) = TcpStream::connect(target).await.unwrap().into_split();
                let back = tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_partner, &mut to_gateway).await;
                });
                let mut buf = vec![0u8; 1024];
                let mut total = 0;
                let pacing = tokio::time::Instant::now();
                loop {
                    if total >= line.stop_after {
                        // Reads nothing more, only notices when the gateway closes the connection.
                        while !from_gateway.ready(tokio::io::Interest::READABLE).await.unwrap().is_read_closed() {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        break;
                    }
                    let n = from_gateway.read(&mut buf).await.unwrap_or(0);
                    if n == 0 || to_partner.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total += n;
                    if total >= line.drop_after {
                        back.abort();
                        return;
                    }
                    tokio::time::sleep_until(pacing + Duration::from_secs_f64(total as f64 / line.bytes_per_sec as f64)).await;
                }
                let _ = hung_up_tx.send(true);
            });
            let gateway = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            Self { dir, engine: sender, conn, gateway: Some(gateway), hung_up }
        }

        async fn push(&self, size: usize) -> (MessageRecord, Duration) {
            let payload: Vec<u8> = (0..size).map(|i| b'A' + (i % 23) as u8).collect();
            let (engine, conn) = (self.engine.clone(), self.conn.clone());
            let started = std::time::Instant::now();
            let push = self.gateway.as_ref().unwrap().spawn(async move { engine.send_message(&conn, "big.edi", "application/EDIFACT", &payload).await });
            let rec = push.await.unwrap().unwrap();
            (rec, started.elapsed())
        }

        /// The gateway's end of the connection lives in the SSH task, so with no task left nothing is open.
        async fn assert_nothing_left_in_gateway(&self) {
            let metrics = self.gateway.as_ref().unwrap().metrics();
            let gone = async {
                while metrics.num_alive_tasks() > 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            if tokio::time::timeout(Duration::from_secs(5), gone).await.is_err() {
                panic!("{} gateway task(s) still running after the push", metrics.num_alive_tasks());
            }
        }

        fn partner_files(&self) -> Vec<String> {
            let inbound = self.dir.join("partner/sftp").join(&self.conn.id).join("inbound");
            fs::read_dir(inbound).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect()
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            if let Some(gateway) = self.gateway.take() {
                gateway.shutdown_background();
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    const STEADY: Line = Line { bytes_per_sec: 1024 * 1024, stop_after: usize::MAX, drop_after: usize::MAX };
    const SHORT: PushLimits = PushLimits {
        io: Duration::from_secs(2),
        upload: Duration::from_secs(60),
        shutdown: Duration::from_secs(1),
        cleanup: Duration::from_secs(5),
    };

    fn assert_failed(rec: &MessageRecord, reason: &str) {
        assert_eq!(rec.status, MessageStatus::Failed);
        assert_eq!(rec.receipt_status.as_deref(), Some("SFTP_ERROR"));
        let err = rec.error_message.as_deref().unwrap();
        assert!(err.contains(reason), "expected '{reason}', got '{err}'");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn slow_upload_is_delivered_as_long_as_it_makes_progress() {
        let rig = Rig::new(STEADY, SHORT).await;
        let (rec, took) = rig.push(6 * 1024 * 1024).await;
        assert_eq!(rec.status, MessageStatus::Delivered, "{:?}", rec.error_message);
        assert!(took > SHORT.io * 2, "the upload must outlast the limit to prove anything, took {took:?}");
        assert_eq!(rig.partner_files(), ["big.edi"]);
        rig.assert_nothing_left_in_gateway().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn partner_that_stops_reading_fails_and_is_disconnected() {
        let limits = PushLimits { cleanup: Duration::from_secs(1), ..SHORT };
        let mut rig = Rig::new(Line { stop_after: 1024 * 1024, ..STEADY }, limits).await;
        let (rec, took) = rig.push(8 * 1024 * 1024).await;
        assert_failed(&rec, "made no progress for 2s");
        assert!(took < Duration::from_secs(8), "{took:?}");
        rig.assert_nothing_left_in_gateway().await;
        tokio::time::timeout(Duration::from_secs(5), rig.hung_up.wait_for(|v| *v)).await.expect("the partner is not told").unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dropped_connection_fails_without_waiting_for_the_limit() {
        let limits = PushLimits { io: Duration::from_secs(30), ..SHORT };
        let rig = Rig::new(Line { drop_after: 1024 * 1024, ..STEADY }, limits).await;
        let (rec, took) = rig.push(4 * 1024 * 1024).await;
        assert_failed(&rec, "was lost during the upload");
        assert!(took < limits.cleanup, "{took:?}");
        rig.assert_nothing_left_in_gateway().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn trickling_partner_is_cut_off_and_the_temp_file_removed() {
        // 24 KB may take 1 s at the slowest allowed speed, plus the 1 s set here. This line needs 3 s.
        let limits = PushLimits { io: Duration::from_secs(30), upload: Duration::from_secs(1), ..SHORT };
        let rig = Rig::new(Line { bytes_per_sec: 8 * 1024, ..STEADY }, limits).await;
        let (rec, took) = rig.push(24 * 1024).await;
        assert_failed(&rec, "too slow, stopped after 2s");
        assert!(took > Duration::from_millis(2500), "did not wait for the partner to remove the file, took {took:?}");
        assert_eq!(rig.partner_files(), Vec::<String>::new());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_stops_a_long_push_and_removes_the_temp_file() {
        // The line needs 3 s for 24 KB and the push is stopped after 2 s, so the removal is confirmed after 3 s at the
        // earliest. It must not share the 2 s limit.
        let limits = PushLimits { io: Duration::from_secs(30), ..SHORT };
        let mut rig = Rig::new(Line { bytes_per_sec: 8 * 1024, ..STEADY }, limits).await;
        let (stop, stopping) = watch::channel(false);
        rig.engine = rig.engine.clone().with_shutdown(stopping);
        let push = async {
            let (rec, took) = rig.push(24 * 1024).await;
            assert_failed(&rec, "gateway is shutting down");
            assert!(took > Duration::from_millis(2500), "did not wait for the partner to remove the file, took {took:?}");
            assert!(took < Duration::from_secs(7), "{took:?}");
        };
        let shutdown = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            stop.send(true).unwrap();
        };
        tokio::join!(push, shutdown);
        assert_eq!(rig.partner_files(), Vec::<String>::new());
    }

    /// A partner that takes no SFTP packet above 34,000 bytes, the least a server has to support, and that
    /// announces the same number for a write, as Apache MINA does.
    #[derive(Clone, Default)]
    struct SmallPacketPartner {
        channel: Arc<Mutex<Option<Channel<Msg>>>>,
        received: Arc<StdMutex<Vec<u8>>>,
        delivered: Arc<StdMutex<Option<String>>>,
    }

    impl russh::server::Handler for SmallPacketPartner {
        type Error = anyhow::Error;
        async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth> {
            Ok(Auth::Accept)
        }
        async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _: &mut Session) -> Result<()> {
            *self.channel.lock().await = Some(channel);
            reply.accept().await;
            Ok(())
        }
        async fn subsystem_request(&mut self, id: ChannelId, _: &str, session: &mut Session) -> Result<()> {
            let channel = self.channel.lock().await.take().unwrap();
            session.channel_success(id)?;
            tokio::spawn(russh_sftp::server::run(channel.into_stream(), self.clone()));
            Ok(())
        }
    }

    impl russh_sftp::server::Handler for SmallPacketPartner {
        type Error = StatusCode;
        fn unimplemented(&self) -> StatusCode {
            StatusCode::OpUnsupported
        }
        async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, StatusCode> {
            let mut version = Version::new();
            version.extensions.insert(russh_sftp::extensions::LIMITS.into(), "1".into());
            Ok(version)
        }
        async fn extended(&mut self, id: u32, _: String, _: Vec<u8>) -> Result<russh_sftp::protocol::Packet, StatusCode> {
            let data = [34_000u64, 34_000, 34_000, 0].iter().flat_map(|n| n.to_be_bytes()).collect();
            Ok(russh_sftp::protocol::ExtendedReply { id, data }.into())
        }
        async fn open(&mut self, id: u32, _: String, _: OpenFlags, _: FileAttributes) -> Result<Handle, StatusCode> {
            Ok(Handle { id, handle: "0123456789abcdef".into() })
        }
        async fn write(&mut self, id: u32, _: SftpHandle, offset: u64, data: Vec<u8>) -> Result<Status, StatusCode> {
            let mut received = self.received.lock().unwrap();
            assert_eq!(received.len() as u64, offset);
            received.extend(data);
            Ok(ok_status(id))
        }
        async fn close(&mut self, id: u32, _: SftpHandle) -> Result<Status, StatusCode> {
            Ok(ok_status(id))
        }
        async fn rename(&mut self, id: u32, _: String, to: String) -> Result<Status, StatusCode> {
            *self.delivered.lock().unwrap() = Some(to);
            Ok(ok_status(id))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn large_file_reaches_a_partner_with_a_small_packet_limit() {
        let mut rig = Rig::new(STEADY, SHORT).await;
        let partner = SmallPacketPartner::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        rig.conn.sftp_port = Some(listener.local_addr().unwrap().port());
        let mut config = russh::server::Config::default();
        config.keys = vec![rig.engine.load_or_create_host_key().unwrap()];
        let config = Arc::new(config);
        let handler = partner.clone();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = russh::server::run_stream(config, stream, handler).await.unwrap().await;
        });
        let (rec, _) = rig.push(3_000_000).await;
        assert_eq!(rec.status, MessageStatus::Delivered, "{:?}", rec.error_message);
        assert_eq!(sha256_hex(&partner.received.lock().unwrap()), rec.payload_sha256);
        assert_eq!(partner.delivered.lock().unwrap().as_deref(), Some("/inbound/big.edi"));
    }

    /// Takes every turn there is.
    async fn all_turns() -> Vec<Option<tokio::sync::SemaphorePermit<'static>>> {
        let mut turns = Vec::new();
        while let Ok(t) = tokio::time::timeout(std::time::Duration::from_millis(100), large_document(2 << 20)).await {
            turns.push(t);
        }
        turns
    }

    #[test]
    fn unreadable_allowlist_blocks_sftp_session() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-sftp-acl-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let engine = Arc::new(SftpEngine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap(), dir.join("sftp")).unwrap());
        let partner = crate::test_partner("P".into(), Protocol::Sftp);
        let handler = SshSessionHandler {
            activity: Arc::new(SessionActivity::new()),
            engine,
            peer: Some("127.0.0.1:4242".parse().unwrap()),
            partner: None,
            key_refused: false,
            channels: Arc::new(Mutex::new(HashMap::new())),
        };
        assert!(handler.check_ip_allowed("user", &partner).is_ok());
        db.set_setting("sftp_global_allowed_ips", "[\"10.0.0.0/8\"").unwrap();
        assert!(handler.check_ip_allowed("user", &partner).is_err(), "corrupt allowlist must fail closed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lost_session_or_a_panic_gives_back_the_turn_and_the_file_name() {
        use russh_sftp::server::Handler;
        use std::sync::atomic::AtomicBool;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-sftp-lost-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let panics = Arc::new(AtomicBool::new(false));
        let p = panics.clone();
        let engine = SftpEngine::new(db.clone(), WormVault::new(dir.join("vault")).unwrap(), LogHub::new(dir.join("logs")).unwrap(), dir.join("sftp"))
            .unwrap()
            .with_inbound_hook(Arc::new(move |_, _| assert!(!p.load(Ordering::SeqCst), "on purpose")));
        let engine = Arc::new(engine);
        let partner = crate::test_partner("P".into(), Protocol::Sftp);
        db.upsert_connection(&partner).unwrap();
        // Every upload has a session of its own and the same file name.
        let upload = |byte: u8| {
            let mut session = VirtualSftpSession {
                engine: engine.clone(),
                partner: partner.clone(),
                partner_root: dir.join("sftp").join(&partner.id),
                activity: Arc::new(SessionActivity::new()),
                open_files: HashMap::new(),
                staged: HashMap::new(),
                read_dirs: HashMap::new(),
                next_handle: 1,
            };
            tokio::spawn(async move {
                let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE;
                let file = session.open(1, "/inbound/same.edi".into(), flags, FileAttributes::default()).await?.handle;
                session.write(2, file.clone(), 0, vec![byte; 2 << 20]).await?;
                session.close(3, file).await.map(|_| ())
            })
        };

        let turns = all_turns().await;
        let count = turns.len();
        let lost = upload(b'a');
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!lost.is_finished(), "it waits for a turn");
        lost.abort();
        drop(turns);
        panics.store(true, Ordering::SeqCst);
        assert!(upload(b'b').await.unwrap_err().is_panic());
        panics.store(false, Ordering::SeqCst);

        tokio::time::timeout(Duration::from_secs(10), upload(b'c')).await.expect("the file name stays taken").unwrap().unwrap();
        assert_eq!(all_turns().await.len(), count, "a turn is lost");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
